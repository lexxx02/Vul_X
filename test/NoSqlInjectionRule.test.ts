/**
 * test/NoSqlInjectionRule.test.ts
 *
 * Suite de pruebas unitarias exhaustivas para la regla NoSqlInjectionRule (CWE-943).
 * Valida la detección precisa de patrones de inyección NoSQL (True Positives) y la
 * ausencia de falsos positivos en código seguro y APIs nativas (False Positives).
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { NoSqlInjectionRule } from '../core/rules/definitions/NoSqlInjectionRule.js';
import { createAnalysisContext } from '../core/parser.js';

describe('NoSqlInjectionRule (CWE-943) - Detección de Inyección NoSQL', () => {
  const rule = new NoSqlInjectionRule();

  it('debe tener las propiedades base de la regla correctamente configuradas', () => {
    assert.equal(rule.id, 'NOSQL_INJECTION');
    assert.equal(rule.severity, 'high');
    assert.ok(rule.supportedLanguages.includes('javascript'));
    assert.ok(rule.supportedLanguages.includes('typescript'));
  });

  // ═════════════════════════════════════════════════════════════
  //  1. True Positives (Casos Positivos que DEBEN detectarse)
  // ═════════════════════════════════════════════════════════════

  describe('True Positives (Vulnerabilidades reales)', () => {
    it('detecta paso directo de req.body.* en User.findOne() para autenticación', () => {
      const code = `
        app.post('/login', async (req, res) => {
          const user = await User.findOne({ username: req.body.username, password: req.body.password });
          res.json(user);
        });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.ok(findings.length > 0, 'Debe detectar la inyección NoSQL');
      const first = findings[0]!;
      assert.equal(first.id, 'NOSQL_INJECTION');
      assert.equal(first.severity, 'high');
      assert.equal(first.line, 3);
      assert.ok(first.description.includes('sin sanitización ni validación'));
      assert.ok(first.recommendation.includes('$eq'));
      assert.ok(first.remediation, 'Debe incluir objeto de remediación');
      assert.ok(first.remediation.fixedSnippet.includes('$eq'));
      assert.ok(first.remediation.diff.includes('-'));
      assert.ok(first.remediation.diff.includes('+'));
    });

    it('detecta paso directo del objeto req.body completo en User.find()', () => {
      const code = `
        app.post('/api/users/search', async (req, res) => {
          const results = await User.find(req.body);
          res.json(results);
        });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 1);
      assert.equal(findings[0]?.id, 'NOSQL_INJECTION');
      assert.equal(findings[0]?.severity, 'high');
      assert.equal(findings[0]?.line, 3);
      assert.ok(findings[0]?.description.includes('paso directo del objeto'));
    });

    it('detecta operador peligroso $where con concatenación de cadenas (severidad critical)', () => {
      const code = `
        const query = { $where: "this.id == " + req.query.id };
        const data = await db.collection('orders').find(query);
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.ok(findings.length > 0);
      const whereFinding = findings.find((f) => f.description.includes('$where'));
      assert.ok(whereFinding, 'Debe encontrar alerta de $where');
      assert.equal(whereFinding.severity, 'critical');
    });

    it('detecta interpolación en template literal dentro de un filtro NoSQL', () => {
      const code = `
        const result = await Product.find({ category: \`\${req.query.cat}\` });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.ok(findings.length > 0);
      assert.equal(findings[0]?.id, 'NOSQL_INJECTION');
      assert.ok(findings[0]?.description.includes('template literal'));
    });

    it('detecta entrada no sanitizada en métodos deleteMany, updateOne y countDocuments', () => {
      const code = `
        await Logs.deleteMany(req.body);
        await Accounts.updateOne({ accountId: req.params.id }, { active: false });
        await Audits.countDocuments(req.query);
      `;
      const context = createAnalysisContext(code, 'typescript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 3);
      assert.ok(findings.every((f) => f.id === 'NOSQL_INJECTION'));
    });

    it('detecta todos los campos vulnerables en líneas separadas y en pipelines aggregate()', () => {
      const code = `
        const user = await User.findOne({
          username: req.body.username,
          password: req.body.password
        });
        const agg = await User.aggregate([
          { $match: { email: req.query.email } }
        ]);
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 3);
      assert.ok(findings.every((f) => f.id === 'NOSQL_INJECTION'));
    });

    it('detecta operador $where con función evaluada en servidor como critical', () => {
      const code = `
        const users = await User.find({
          $where: function() { return this.role === 'admin'; }
        });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 1);
      assert.equal(findings[0]?.severity, 'critical');
      assert.ok(findings[0]?.remediation?.fixedSnippet.includes('/*'));
    });
  });

  // ═════════════════════════════════════════════════════════════
  //  2. False Positives (Casos Seguros que NO deben alertar)
  // ═════════════════════════════════════════════════════════════

  describe('False Positives (Código seguro que NO debe generar alertas)', () => {
    it('ignora consultas con literales estáticos seguros y operaciones puramente estáticas', () => {
      const code = `
        const admin = await User.findOne({ email: 'admin@vulx.com', role: 'administrator', active: true });
        const count = await User.countDocuments({ status: 1, offset: 10 + 5, tag: 'role_' + 'admin' });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 0, 'No debe generar alertas para valores literales');
    });

    it('ignora consultas protegidas con casting explícito a tipo primitivo String(), Number() y objetos anidados seguros', () => {
      const code = `
        const user = await User.findOne({
          username: String(req.body.username).trim(),
          age: Number(req.query.age),
          id: parseInt(req.params.id, 10),
          profile: {
            nick: String(req.body.nick)
          }
        });
      `;
      const context = createAnalysisContext(code, 'typescript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 0, 'El casting a primitivo previene la inyección de operadores BSON');
    });

    it('ignora consultas que confinan el valor mediante el operador $eq explícito', () => {
      const code = `
        const user = await User.findOne({
          username: { $eq: req.body.username },
          password: { $eq: req.body.password }
        });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 0, 'El operador $eq explícito previene la inyección de operadores');
    });

    it('ignora el método nativo Array.prototype.find() de JavaScript', () => {
      const code = `
        const numbers = [1, 2, 3, 4, 5];
        const match = numbers.find((num) => num === 3);
        const users = [{ id: 1, name: 'Alice' }];
        const found = users.find(function(u) { return u.id === 1; });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 0, 'No debe confundir Array.find() con consultas de Mongoose');
    });

    it('ignora consultas que utilizan funciones de sanitización explícita', () => {
      const code = `
        const safeQuery = sanitize(req.body);
        const user = await User.find({ user: sanitizeInput(req.body.username) });
      `;
      const context = createAnalysisContext(code, 'javascript');
      const findings = rule.evaluate(context);

      assert.equal(findings.length, 0, 'Las entradas con sanitizador explícito deben ser ignoradas');
    });
  });
});
