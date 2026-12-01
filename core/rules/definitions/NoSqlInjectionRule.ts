import type { SyntaxNode } from 'tree-sitter';
import { SecurityRule } from '../SecurityRule.js';
import type { AnalysisContext, Vulnerability, Remediation } from '../SecurityRule.js';

/**
 * Regla: Detector de Inyección NoSQL (NoSQL Injection)
 *
 * Analiza el AST de Tree-sitter para detectar consultas a bases de datos documentales
 * (como MongoDB o Mongoose) donde se pasan directamente objetos de entrada de usuario
 * (req.body, req.query, req.params) o se utiliza el operador peligroso $where.
 *
 * Patrones detectados:
 * 1. Inyección de Operadores (Operator Injection): User.findOne({ username: req.body.username, password: req.body.password })
 *    Un atacante puede enviar { "username": "admin", "password": { "$gt": "" } } para eludir la autenticación.
 * 2. Pasaje directo de objetos de petición: User.find(req.body) o User.find(req.query)
 * 3. Uso peligroso de $where: Cláusula { $where: ... } evaluada dinámicamente en el motor de la base de datos.
 * 4. Concatenación de cadenas o template literals con entradas dinámicas dentro de filtros NoSQL.
 *
 * Referencias:
 * - CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
 * - OWASP Top 10 A03:2021 - Injection
 */
export class NoSqlInjectionRule extends SecurityRule {
  readonly id = 'NOSQL_INJECTION';
  readonly name = 'Posible Inyección NoSQL (MongoDB/Mongoose)';
  readonly description =
    'Detecta paso directo de parámetros de entrada no sanitizados (req.body, req.query, req.params) ' +
    'o uso del operador $where en consultas NoSQL, permitiendo bypass de autenticación o exfiltración de datos.';
  readonly severity = 'high' as const;
  readonly supportedLanguages = ['javascript', 'typescript'];

  /**
   * Métodos típicos de consulta en Mongoose y MongoDB Driver
   */
  private readonly NOSQL_QUERY_METHODS =
    /^(find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|findById|findByIdAndUpdate|findByIdAndDelete|update|updateOne|updateMany|deleteMany|deleteOne|countDocuments|count|aggregate|remove)$/;

  /**
   * Expresión regular para identificar referencias a entradas de petición HTTP
   */
  private readonly HTTP_INPUT_PATTERN =
    /\b(req|request|ctx|event)(\.request)?\.(body|query|params|headers)(\.[\w$]+)*\b/;

  /**
   * Funciones seguras que convierten o sanitizan entradas antes de pasarlas al filtro NoSQL
   */
  private readonly SAFE_CAST_OR_SANITIZE_PATTERN =
    /^(String|Number|Boolean|parseInt|parseFloat)$|sanitize/i;

  evaluate(context: AnalysisContext): Vulnerability[] {
    const vulnerabilities: Vulnerability[] = [];

    this.walkTree(context.rootNode, (node: SyntaxNode) => {
      // 1. Detección en llamadas a métodos de consulta NoSQL
      if (node.type === 'call_expression') {
        this.checkQueryCallExpression(node, vulnerabilities);
      }

      // 2. Detección de operador $where en literales de objeto independientes
      if (node.type === 'object') {
        this.checkWhereOperatorInObject(node, vulnerabilities);
      }
    });

    // Deduplicar vulnerabilidades por línea, columna e ID idénticos
    const uniqueMap = new Map<string, Vulnerability>();
    for (const v of vulnerabilities) {
      const key = `${v.line}:${v.column}:${v.id}`;
      if (!uniqueMap.has(key)) {
        uniqueMap.set(key, v);
      }
    }

    return Array.from(uniqueMap.values());
  }

  /**
   * Inspecciona una llamada a método de consulta NoSQL (Mongoose / MongoDB).
   */
  private checkQueryCallExpression(
    callNode: SyntaxNode,
    vulnerabilities: Vulnerability[]
  ): void {
    const functionNode = callNode.childForFieldName('function');
    if (!functionNode || functionNode.type !== 'member_expression') return;

    const property = functionNode.childForFieldName('property');
    if (!property || !this.NOSQL_QUERY_METHODS.test(property.text)) return;

    const methodName = property.text;
    const argsNode = callNode.childForFieldName('arguments');
    if (!argsNode || argsNode.namedChildren.length === 0) return;

    const queryArg = argsNode.namedChildren[0];
    if (!queryArg) return;

    // Descartar False Positive: Array.prototype.find(x => x === 2) o .find(function(x) { ... })
    if (queryArg.type === 'arrow_function' || queryArg.type === 'function_expression') {
      return;
    }

    // Caso 1: Pasaje directo de req.body o req.query como argumento de filtro completo
    // Ej: User.find(req.body) o User.find(req.query)
    if (this.isDirectHttpInput(queryArg)) {
      vulnerabilities.push(
        this.createVulnerability(
          callNode,
          queryArg,
          `Se detectó el paso directo del objeto "${queryArg.text}" como filtro en la consulta "${methodName}()". ` +
            'Pasar el cuerpo o los parámetros de la petición sin validación permite a un atacante inyectar operadores ' +
            'NoSQL arbitrarios ({ $ne: null }, { $gt: "" }, { $regex: ".*" }) para alterar la lógica de la consulta o extraer datos confidenciales.',
          'high',
          undefined,
          queryArg.text
        )
      );
      return;
    }

    // Caso 2: Objeto literal o arreglo de etapas (ej: aggregate([{ $match: ... }]))
    if (queryArg.type === 'object') {
      this.inspectFilterObject(callNode, queryArg, vulnerabilities);
    } else if (queryArg.type === 'array') {
      for (const item of queryArg.namedChildren) {
        if (item.type === 'object') {
          this.inspectFilterObject(callNode, item, vulnerabilities);
        }
      }
    }
  }

  /**
   * Recorre los pares clave-valor de un objeto de consulta NoSQL buscando patrones vulnerables.
   */
  private inspectFilterObject(
    callNode: SyntaxNode,
    objectNode: SyntaxNode,
    vulnerabilities: Vulnerability[]
  ): void {
    for (const pair of objectNode.namedChildren) {
      if (pair.type !== 'pair') continue;

      const keyNode = pair.childForFieldName('key');
      const valueNode = pair.childForFieldName('value');
      if (!keyNode || !valueNode) continue;

      const keyText = keyNode.text.replace(/['"`]/g, '');

      // Caso 2a: Operador $where dentro de una consulta
      if (keyText === '$where' && this.isDangerousWhereValue(valueNode)) {
        vulnerabilities.push(
          this.createVulnerability(
            callNode,
            pair,
            'Se detectó el uso del operador "$where" en la consulta NoSQL. ' +
              'El operador "$where" evalúa código JavaScript dentro del motor de base de datos de MongoDB. ' +
              'Si se combina con entradas dinámicas o funciones sin validación, permite inyección NoSQL y ejecución arbitraria de código (CWE-943).',
            'critical',
            '$where'
          )
        );
        continue;
      }

      // Caso 2b: Concatenación con operador '+' dentro de un campo de filtro (excluyendo constantes estáticas como 1 + 2)
      if (valueNode.type === 'binary_expression') {
        const operator = valueNode.childForFieldName('operator');
        if (operator && operator.text === '+' && !this.isStaticLiteral(valueNode)) {
          vulnerabilities.push(
            this.createVulnerability(
              callNode,
              pair,
              `Se detectó concatenación de cadenas mediante el operador "+" en el campo "${keyText}" de la consulta NoSQL. ` +
                'Construir filtros NoSQL dinámicos mediante concatenación permite la manipulación de la consulta mediante inyección NoSQL.',
              'high',
              keyText,
              valueNode.text
            )
          );
          continue;
        }
      }

      // Caso 2c: Template literal con interpolación ${...}
      if (valueNode.type === 'template_string') {
        const hasInterpolation = valueNode.children.some(
          (c) => c.type === 'template_substitution'
        );
        if (hasInterpolation) {
          vulnerabilities.push(
            this.createVulnerability(
              callNode,
              pair,
              `Se detectó interpolación en template literal para el campo "${keyText}" en la consulta NoSQL. ` +
                'La interpolación de entradas no validadas en consultas NoSQL permite alterar la lógica de selección de documentos.',
              'high',
              keyText,
              valueNode.text
            )
          );
          continue;
        }
      }

      // Si el valor es un sub-objeto sin $eq (ej: $match: { username: req.body.username }), inspeccionar recursivamente
      if (valueNode.type === 'object' && !this.hasExplicitEqOperator(valueNode)) {
        this.inspectFilterObject(callNode, valueNode, vulnerabilities);
        continue;
      }

      // Caso 2d: Asignación directa de req.body.* o req.query.* sin sanitizar ni cast estricto
      if (this.isUnsanitizedUserInput(valueNode)) {
        vulnerabilities.push(
          this.createVulnerability(
            callNode,
            pair,
            `El campo de búsqueda "${keyText}" recibe directamente "${valueNode.text}" sin sanitización ni validación de tipo estricta. ` +
              'En bases de datos NoSQL como MongoDB, si el usuario envía un objeto en lugar de una cadena ' +
              '(ej: {"password": {"$gt": ""}}), MongoDB interpretará el operador BSON y permitirá eludir la autenticación (CWE-943).',
            'high',
            keyText,
            valueNode.text
          )
        );
      }
    }
  }

  /**
   * Inspecciona si un objeto literal contiene la clave peligrosa $where fuera de llamadas directas
   * (por ejemplo, construido en una variable antes de pasarlo a find()).
   */
  private checkWhereOperatorInObject(
    objectNode: SyntaxNode,
    vulnerabilities: Vulnerability[]
  ): void {
    for (const pair of objectNode.namedChildren) {
      if (pair.type !== 'pair') continue;

      const keyNode = pair.childForFieldName('key');
      const valueNode = pair.childForFieldName('value');
      if (!keyNode || !valueNode) continue;

      const keyText = keyNode.text.replace(/['"`]/g, '');
      if (keyText === '$where' && this.isDangerousWhereValue(valueNode)) {
        vulnerabilities.push(
          this.createVulnerability(
            objectNode,
            pair,
            'Se detectó el uso del operador de evaluación JavaScript "$where" en un objeto de consulta NoSQL. ' +
              'El operador $where evalúa código en el contexto del motor de la base de datos y puede ser explotado ' +
              'para ejecutar código malicioso o extraer información no autorizada si se suministran entradas dinámicas (CWE-943).',
            'critical',
            '$where'
          )
        );
      }
    }
  }

  /**
   * Verifica si el valor asignado a $where representa evaluación dinámica, template literal o función.
   */
  private isDangerousWhereValue(valueNode: SyntaxNode): boolean {
    if (
      valueNode.type === 'template_string' ||
      valueNode.type === 'function_expression' ||
      valueNode.type === 'arrow_function'
    ) {
      return true;
    }

    return !this.isStaticLiteral(valueNode);
  }

  /**
   * Determina si un nodo es exclusivamente un literal estático o una operación entre literales estáticos.
   */
  private isStaticLiteral(node: SyntaxNode): boolean {
    if (
      node.type === 'string' ||
      node.type === 'number' ||
      node.type === 'true' ||
      node.type === 'false' ||
      node.type === 'null' ||
      node.type === 'regex'
    ) {
      return true;
    }

    if (node.type === 'template_string') {
      return !node.children.some((c) => c.type === 'template_substitution');
    }

    if (node.type === 'binary_expression') {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      return Boolean(left && right && this.isStaticLiteral(left) && this.isStaticLiteral(right));
    }

    if (node.type === 'parenthesized_expression') {
      const inner = node.namedChildren[0];
      return Boolean(inner && this.isStaticLiteral(inner));
    }

    return false;
  }

  /**
   * Verifica si un objeto confina explícitamente su comparación mediante el operador $eq.
   */
  private hasExplicitEqOperator(objectNode: SyntaxNode): boolean {
    return objectNode.namedChildren.some((child) => {
      if (child.type !== 'pair') return false;
      const key = child.childForFieldName('key');
      return Boolean(key && key.text.replace(/['"`]/g, '') === '$eq');
    });
  }

  /**
   * Verifica si un nodo sintáctico representa una referencia directa a req.body, req.query, req.params o ctx.request.body.
   */
  private isDirectHttpInput(node: SyntaxNode): boolean {
    const text = node.text.trim();
    return /^(req|request|ctx|event)(\.request)?\.(body|query|params)$/.test(text);
  }

  /**
   * Verifica si una llamada o cadena de métodos proviene de un cast o sanitización explícita,
   * por ejemplo: String(req.body.user) o String(req.body.user).trim().
   */
  private isSafeCastOrSanitizedCall(node: SyntaxNode): boolean {
    let current: SyntaxNode | null = node;

    while (current) {
      if (current.type === 'call_expression') {
        const fn = current.childForFieldName('function');
        if (!fn) return false;

        if (fn.type === 'identifier' && this.SAFE_CAST_OR_SANITIZE_PATTERN.test(fn.text)) {
          return true;
        }

        if (fn.type === 'member_expression') {
          const property = fn.childForFieldName('property');
          if (property && /sanitize/i.test(property.text)) {
            return true;
          }
          // Seguir inspeccionando el objeto receptor en cadenas como String(x).trim()
          current = fn.childForFieldName('object');
          continue;
        }

        return false;
      }

      if (current.type === 'parenthesized_expression') {
        current = current.namedChildren[0] ?? null;
        continue;
      }

      return false;
    }

    return false;
  }

  /**
   * Determina si un nodo de valor contiene una entrada de usuario no sanitizada.
   * Filtra falsos positivos como literales estáticos, casting primitivo o confinamiento { $eq: ... }.
   */
  private isUnsanitizedUserInput(node: SyntaxNode): boolean {
    // Descartar False Positive 1: Literales estáticos
    if (this.isStaticLiteral(node)) {
      return false;
    }

    // Descartar False Positive 2: Casting explícito o función de sanitización (incluye cadenas .trim())
    if (this.isSafeCastOrSanitizedCall(node)) {
      return false;
    }

    // Descartar False Positive 3: Confinamiento explícito con operador $eq
    if (node.type === 'object' && this.hasExplicitEqOperator(node)) {
      return false;
    }

    // Detectar si accede a propiedades de entrada HTTP (incluye aserciones TS como `req.body.x as string`,
    // ya que los tipos TypeScript se borran en tiempo de ejecución y no validan tipos en runtime)
    return this.HTTP_INPUT_PATTERN.test(node.text);
  }

  /**
   * Genera el objeto de vulnerabilidad con coordenadas precisas y remediación estructurada.
   */
  private createVulnerability(
    targetNode: SyntaxNode,
    highlightNode: SyntaxNode,
    description: string,
    severity: 'high' | 'critical',
    fieldName?: string,
    fieldValue?: string
  ): Vulnerability {
    const startLine = highlightNode.startPosition.row + 1;
    const endLine = highlightNode.endPosition.row + 1;
    const startColumn = highlightNode.startPosition.column;
    const endColumn = highlightNode.endPosition.column;

    let fixedSnippet = '';
    const originalText = highlightNode.text;

    if (fieldName === '$where') {
      fixedSnippet = '/* Reemplazar $where por operador nativo seguro, ej: campo: { $eq: String(input) } */';
    } else if (fieldName && fieldValue) {
      fixedSnippet = `${fieldName}: { $eq: String(${fieldValue}) }`;
    } else if (fieldValue) {
      fixedSnippet = `mongoSanitize(${fieldValue})`;
    } else {
      fixedSnippet = `mongoSanitize(${originalText})`;
    }

    const origLines = originalText.trimEnd().split(/\r?\n/);
    const fixedLines = fixedSnippet.trimEnd().split(/\r?\n/);
    const diffRows: string[] = [
      `@@ -${startLine},${origLines.length} +${startLine},${fixedLines.length} @@`,
      ...origLines.map((l) => `- ${l}`),
      ...fixedLines.map((l) => `+ ${l}`),
    ];

    const remediation: Remediation = {
      explanation:
        'Para prevenir la inyección NoSQL (CWE-943), asegúrate de que los valores recibidos sean estrictamente de tipo primitivo ' +
        '(utilizando String() o Number()), confina la comparación mediante el operador explícito { $eq: ... } ' +
        'o utiliza middlewares de sanitización como "mongo-sanitize" para eliminar claves con prefijo "$".',
      fixedSnippet,
      diff: diffRows.join('\n'),
      replacementRange: {
        startLine,
        endLine,
        startColumn,
        endColumn,
      },
    };

    return {
      id: this.id,
      name: this.name,
      description,
      severity,
      line: startLine,
      column: startColumn,
      codeSnippet: targetNode.text,
      recommendation:
        'Sanitiza las entradas de usuario antes de pasarlas a consultas NoSQL. ' +
        'Utiliza el operador explícito "$eq" (ej: { user: { $eq: req.body.user } }), valida tipos con esquemas ' +
        '(como Zod o Joi), o implementa el middleware "mongo-sanitize" para remover operadores BSON maliciosos.',
      remediation,
    };
  }

  /**
   * Recorrido recursivo en profundidad del AST de Tree-sitter.
   */
  private walkTree(
    node: SyntaxNode,
    callback: (node: SyntaxNode) => void
  ): void {
    callback(node);
    for (let i = 0; i < node.childCount; i++) {
      const child = node.child(i);
      if (child) {
        this.walkTree(child, callback);
      }
    }
  }
}
