#!/usr/bin/env node
/**
 * VulX Security Scanner — CLI de Terminal para CI/CD y Desarrollo Local
 *
 * Permite ejecutar análisis SAST estático y asistido por IA directamente
 * desde la terminal o pipelines de CI/CD (GitHub Actions, GitLab CI, Jenkins).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAnalyzer, type AnalysisResult } from '../core/Analyzer.js';
import type { Vulnerability } from '../core/rules/SecurityRule.js';
import { generateStaticHtmlReport } from './services/DashboardService.js';

export interface CliOptions {
  target: string;
  format: 'text' | 'json' | 'html' | 'sarif';
  output?: string;
  failOn: 'critical' | 'high' | 'medium' | 'low' | 'none';
  includeRemediation: boolean;
  deepScan: boolean;
  quiet: boolean;
  help: boolean;
  version: boolean;
}

export interface FileAnalysisRecord {
  filePath: string;
  code: string;
  result: AnalysisResult;
}

export interface CliScanSummary {
  filesScanned: number;
  filesWithIssues: number;
  totalVulnerabilities: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  durationMs: number;
  riskScore: number;
  passed: boolean;
}

// ────────────────────────────────────────────────────────────
//  Colores ANSI para terminal (sin dependencias externas)
// ────────────────────────────────────────────────────────────
const c = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bgRed: '\x1b[41m\x1b[37m\x1b[1m',
  bgGreen: '\x1b[42m\x1b[30m\x1b[1m',
  bgYellow: '\x1b[43m\x1b[30m\x1b[1m',
  bgCyan: '\x1b[46m\x1b[30m\x1b[1m',
};

const SUPPORTED_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs',
  '.ts', '.mts', '.cts',
  '.jsx', '.tsx'
]);

const IGNORED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'out', '.vscode',
  'coverage', '.next', 'build', '.gemini'
]);

/**
 * Parsea los argumentos de línea de comandos
 */
export function parseArgs(argv: string[]): CliOptions {
  const args = argv.slice(2);
  const options: CliOptions = {
    target: '',
    format: 'text',
    failOn: 'critical',
    includeRemediation: true,
    deepScan: false,
    quiet: false,
    help: false,
    version: false,
  };

  let i = 0;
  while (i < args.length) {
    const arg = args[i];

    if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else if (arg === '--version' || arg === '-v') {
      options.version = true;
    } else if (arg === '--quiet' || arg === '-q') {
      options.quiet = true;
    } else if (arg === '--deep-scan') {
      options.deepScan = true;
    } else if (arg === '--no-remediation') {
      options.includeRemediation = false;
    } else if (arg === '--format' || arg === '-f') {
      i++;
      const val = (args[i] || '').toLowerCase();
      if (['text', 'json', 'html', 'sarif'].includes(val)) {
        options.format = val as any;
      }
    } else if (arg === '--output' || arg === '-o') {
      i++;
      const outVal = args[i];
      if (outVal !== undefined) options.output = outVal;
    } else if (arg === '--fail-on') {
      i++;
      const val = (args[i] ?? '').toLowerCase();
      if (['critical', 'high', 'medium', 'low', 'none'].includes(val)) {
        options.failOn = val as any;
      }
    } else if (arg === 'scan') {
      // Ignorar comando explícito 'scan' si se usa 'vulx scan <target>'
    } else if (arg !== undefined && !arg.startsWith('-')) {
      if (!options.target) {
        options.target = arg as string;
      }
    }
    i++;
  }

  return options;
}

/**
 * Recopila archivos de código a analizar recursivamente
 */
export function collectFiles(targetPath: string): string[] {
  const resolved = path.resolve(process.cwd(), targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`La ruta especificada no existe: ${resolved}`);
  }

  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const ext = path.extname(resolved).toLowerCase();
    return SUPPORTED_EXTENSIONS.has(ext) ? [resolved] : [];
  }

  const files: string[] = [];
  function walk(dir: string) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name) && !entry.name.startsWith('.')) {
          walk(path.join(dir, entry.name));
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SUPPORTED_EXTENSIONS.has(ext)) {
          files.push(path.join(dir, entry.name));
        }
      }
    }
  }

  walk(resolved);
  return files;
}

/**
 * Muestra el manual de ayuda de la CLI
 */
export function printHelp(): void {
  console.log(`
${c.bold}VulX Security Scanner v1.0.0${c.reset} — SAST Engine + AI Remediation

${c.bold}USO:${c.reset}
  vulx [scan] <ruta-archivo-o-carpeta> [opciones]
  npm run scan -- <ruta> [opciones]

${c.bold}ARGUMENTOS:${c.reset}
  <ruta>                  Archivo o carpeta a auditar (ej. ./samples/login-service.js o ./src)

${c.bold}OPCIONES:${c.reset}
  -f, --format <formato>  Formato de salida: text, json, html, sarif (por defecto: text)
  -o, --output <archivo>  Guarda el reporte en el archivo indicado (ej. -o report.html)
  --fail-on <severidad>   Falla con exit code 1 según severidad: critical, high, medium, low, none (defecto: critical)
  --deep-scan             Activa auditoría semántica profunda con modelo IA local
  --no-remediation        Desactiva enriquecimiento de parches para acelerar el escaneo
  -q, --quiet             Modo silencioso, muestra solo el resumen final
  -v, --version           Muestra la versión de VulX CLI
  -h, --help              Muestra esta ayuda

${c.bold}EJEMPLOS DE USO:${c.reset}
  # Escaneo básico de un archivo
  vulx scan ./samples/login-service.js

  # Escaneo de un proyecto completo para CI/CD (falla si hay vulnerabilidades Altas o Críticas)
  vulx scan ./src --fail-on high

  # Generar reporte ejecutivo en HTML
  vulx scan ./samples --format html --output auditoria-vulx.html

  # Generar reporte estándar SARIF para GitHub Code Scanning
  vulx scan ./src --format sarif --output results.sarif
`);
}

/**
 * Muestra la cabecera estilizada de VulX en la terminal
 */
export function printBanner(): void {
  console.log(`${c.cyan}${c.bold}
   __   __      _ __  __
   \\ \\ / /_  _ | |\\ \\/ /   ${c.white}VulX Security Scanner ${c.dim}v1.0.0${c.reset}${c.cyan}
    \\ V /| || || | >  <    ${c.dim}Static Application Security Testing Engine${c.reset}${c.cyan}
     \\_/  \\_,_||_|/_/\\_\\   ${c.dim}AST (Tree-sitter) + AI Remediation Core${c.reset}
`);
}

/**
 * Genera el reporte SARIF (OASIS Standard v2.1.0) para integración con GitHub Actions / CI/CD
 */
export function generateSarifReport(records: FileAnalysisRecord[], summary?: CliScanSummary): any {
  const allVulns: Array<{ vuln: Vulnerability; file: string }> = [];
  for (const r of records) {
    for (const v of r.result.vulnerabilities) {
      allVulns.push({ vuln: v, file: r.filePath });
    }
  }

  const rulesMap = new Map<string, Vulnerability>();
  allVulns.forEach(({ vuln }) => {
    if (!rulesMap.has(vuln.id)) {
      rulesMap.set(vuln.id, vuln);
    }
  });

  const sarifRules = Array.from(rulesMap.values()).map((v) => ({
    id: v.id,
    name: v.name,
    shortDescription: { text: v.name },
    fullDescription: { text: v.description },
    help: { text: v.recommendation },
    properties: {
      tags: ['security', v.severity],
      precision: 'very-high',
    },
  }));

  const levelMap: Record<string, string> = {
    critical: 'error',
    high: 'error',
    medium: 'warning',
    low: 'note',
  };

  const results = allVulns.map(({ vuln, file }) => ({
    ruleId: vuln.id,
    level: levelMap[vuln.severity] || 'warning',
    message: {
      text: `${vuln.name}: ${vuln.description}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: path.relative(process.cwd(), file).replace(/\\/g, '/'),
          },
          region: {
            startLine: vuln.line,
            startColumn: vuln.column || 1,
            snippet: vuln.codeSnippet ? { text: vuln.codeSnippet } : undefined,
          },
        },
      },
    ],
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'VulX Security Analyzer',
            version: '1.0.0',
            informationUri: 'https://github.com/lexxx02/Vul_X',
            rules: sarifRules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * Función principal que orquesta la ejecución de la CLI
 */
export async function runCli(argv: string[] = process.argv): Promise<number> {
  const options = parseArgs(argv);

  if (options.help) {
    printHelp();
    return 0;
  }

  if (options.version) {
    console.log('VulX Security Scanner v1.0.0');
    return 0;
  }

  if (!options.target) {
    console.error(`${c.red}Error:${c.reset} Debes especificar un archivo o carpeta a analizar.`);
    console.log(`Ejemplo: ${c.cyan}vulx scan ./samples/login-service.js${c.reset}`);
    console.log(`Escribe ${c.bold}vulx --help${c.reset} para más opciones.\n`);
    return 2;
  }

  let filePaths: string[] = [];
  try {
    filePaths = collectFiles(options.target);
  } catch (err: any) {
    console.error(`${c.red}Error:${c.reset} ${err.message}`);
    return 2;
  }

  if (filePaths.length === 0) {
    console.log(`${c.yellow}Aviso:${c.reset} No se encontraron archivos JavaScript/TypeScript compatibles en: ${options.target}`);
    return 0;
  }

  if (!options.quiet && options.format === 'text') {
    printBanner();
    console.log(`${c.dim}Objetivo:${c.reset} ${c.bold}${path.resolve(options.target)}${c.reset} (${filePaths.length} archivo(s))`);
    console.log(`${c.dim}Iniciando análisis SAST...${c.reset}\n`);
  }

  const startTime = performance.now();
  const analyzer = createAnalyzer({ timeoutMs: 3000 });
  const records: FileAnalysisRecord[] = [];

  let totalCritical = 0;
  let totalHigh = 0;
  let totalMedium = 0;
  let totalLow = 0;

  for (const filePath of filePaths) {
    const code = fs.readFileSync(filePath, 'utf8');
    const ext = path.extname(filePath).toLowerCase();
    const language = (ext === '.ts' || ext === '.tsx' || ext === '.mts' || ext === '.cts') ? 'typescript' : 'javascript';

    const result = await analyzer.analyze({
      code,
      language,
      filePath,
      includeRemediation: options.includeRemediation,
      deepScan: options.deepScan,
    });

    records.push({ filePath, code, result });

    totalCritical += result.summary.critical;
    totalHigh += result.summary.high;
    totalMedium += result.summary.medium;
    totalLow += result.summary.low;
  }

  const durationMs = Math.round(performance.now() - startTime);
  const totalVulns = totalCritical + totalHigh + totalMedium + totalLow;
  const filesWithIssues = records.filter(r => r.result.vulnerabilities.length > 0).length;

  const rawScore = (totalCritical * 3.5) + (totalHigh * 2.0) + (totalMedium * 1.0) + (totalLow * 0.5);
  const riskScore = Math.min(10, Math.round(rawScore * 10) / 10);

  // Determinar si pasa o falla según --fail-on
  let passed = true;
  if (options.failOn === 'critical' && totalCritical > 0) passed = false;
  if (options.failOn === 'high' && (totalCritical > 0 || totalHigh > 0)) passed = false;
  if (options.failOn === 'medium' && (totalCritical > 0 || totalHigh > 0 || totalMedium > 0)) passed = false;
  if (options.failOn === 'low' && totalVulns > 0) passed = false;

  const summary: CliScanSummary = {
    filesScanned: filePaths.length,
    filesWithIssues,
    totalVulnerabilities: totalVulns,
    critical: totalCritical,
    high: totalHigh,
    medium: totalMedium,
    low: totalLow,
    durationMs,
    riskScore,
    passed,
  };

  // ────────────────────────────────────────────────────────────
  //  Generación de Salidas
  // ────────────────────────────────────────────────────────────

  if (options.format === 'json') {
    const jsonOutput = {
      vulxVersion: '1.0.0',
      timestamp: new Date().toISOString(),
      summary,
      results: records.map(r => ({
        file: path.relative(process.cwd(), r.filePath).replace(/\\/g, '/'),
        summary: r.result.summary,
        vulnerabilities: r.result.vulnerabilities,
      })),
    };
    const jsonString = JSON.stringify(jsonOutput, null, 2);
    if (options.output) {
      fs.writeFileSync(options.output, jsonString, 'utf8');
      if (!options.quiet) console.log(`${c.green}✓${c.reset} Reporte JSON guardado en: ${options.output}`);
    } else {
      console.log(jsonString);
    }
    return passed ? 0 : 1;
  }

  if (options.format === 'sarif') {
    const sarifData = generateSarifReport(records, summary);
    const sarifString = JSON.stringify(sarifData, null, 2);
    if (options.output) {
      fs.writeFileSync(options.output, sarifString, 'utf8');
      if (!options.quiet) console.log(`${c.green}✓${c.reset} Reporte SARIF guardado en: ${options.output}`);
    } else {
      console.log(sarifString);
    }
    return passed ? 0 : 1;
  }

  if (options.format === 'html') {
    // Si se especificó formato HTML, generar reporte estático
    const primaryRecord = records.find(r => r.result.vulnerabilities.length > 0) ?? records[0];
    if (!primaryRecord) return passed ? 0 : 1;
    const htmlReport = generateStaticHtmlReport(
      primaryRecord.result,
      primaryRecord.code,
      path.relative(process.cwd(), primaryRecord.filePath).replace(/\\/g, '/')
    );
    const outPath = options.output || 'vulx-security-report.html';
    fs.writeFileSync(outPath, htmlReport, 'utf8');
    if (!options.quiet) {
      console.log(`${c.green}✓${c.reset} Reporte HTML ejecutivo generado en: ${c.bold}${outPath}${c.reset}`);
    }
    return passed ? 0 : 1;
  }

  // ────────────────────────────────────────────────────────────
  //  Salida Estándar por Terminal (Formato Texto)
  // ────────────────────────────────────────────────────────────

  for (const record of records) {
    const relFile = path.relative(process.cwd(), record.filePath).replace(/\\/g, '/');
    const vulns = record.result.vulnerabilities;

    if (vulns.length === 0) {
      if (!options.quiet && records.length <= 5) {
        console.log(` ${c.green}✓${c.reset} ${c.dim}${relFile}${c.reset} — ${c.green}Sin vulnerabilidades${c.reset}`);
      }
      continue;
    }

    console.log(`\n${c.bold}📂 ${relFile}${c.reset} ${c.dim}(${vulns.length} hallazgo(s))${c.reset}`);
    console.log(`${c.dim}${'─'.repeat(72)}${c.reset}`);

    vulns.forEach((v, idx) => {
      let sevTag = ` ${v.severity.toUpperCase()} `;
      if (v.severity === 'critical') sevTag = `${c.bgRed}${sevTag}${c.reset}`;
      else if (v.severity === 'high') sevTag = `${c.bgYellow}${sevTag}${c.reset}`;
      else if (v.severity === 'medium') sevTag = `${c.yellow}${c.bold}[${v.severity.toUpperCase()}]${c.reset}`;
      else sevTag = `${c.cyan}${c.bold}[${v.severity.toUpperCase()}]${c.reset}`;

      console.log(`\n  ${sevTag} ${c.bold}${v.name}${c.reset} ${c.dim}(${v.id})${c.reset}`);
      console.log(`     ${c.dim}Ubicación:${c.reset} ${c.cyan}Línea ${v.line}:${v.column}${c.reset}`);
      console.log(`     ${c.dim}Detalle:${c.reset}   ${v.description}`);

      if (v.codeSnippet) {
        console.log(`     ${c.dim}Código vulnerable:${c.reset}`);
        console.log(`       ${c.red}${v.codeSnippet.trim()}${c.reset}`);
      }

      console.log(`     ${c.dim}Solución sugerida:${c.reset} ${c.white}${v.recommendation}${c.reset}`);

      if (v.remediation?.diff) {
        console.log(`     ${c.dim}Parche de remediación:${c.reset}`);
        v.remediation.diff.split('\n').forEach(line => {
          if (line.startsWith('+')) console.log(`       ${c.green}${line}${c.reset}`);
          else if (line.startsWith('-')) console.log(`       ${c.red}${line}${c.reset}`);
          else if (line.startsWith('@')) console.log(`       ${c.magenta}${line}${c.reset}`);
        });
      }
    });
  }

  // Si se solicitó exportar a archivo además del texto en consola
  if (options.output) {
    const primaryRecord = records.find(r => r.result.vulnerabilities.length > 0) ?? records[0];
    if (primaryRecord) {
      const htmlReport = generateStaticHtmlReport(
        primaryRecord.result,
        primaryRecord.code,
        path.relative(process.cwd(), primaryRecord.filePath).replace(/\\/g, '/')
      );
      fs.writeFileSync(options.output, htmlReport, 'utf8');
      console.log(`\n${c.green}✓${c.reset} Reporte HTML ejecutivo guardado en: ${c.bold}${options.output}${c.reset}`);
    }
  }

  // ────────────────────────────────────────────────────────────
  //  Caja de Resumen Final
  // ────────────────────────────────────────────────────────────
  console.log(`\n${c.bold}┌──────────────────────────────────────────────────────────┐${c.reset}`);
  console.log(`${c.bold}│                RESUMEN DE SEGURIDAD VULX                 │${c.reset}`);
  console.log(`├───────────────────────────────┬──────────────────────────┤`);
  console.log(`│ Archivos analizados           │ ${String(summary.filesScanned).padEnd(24)} │`);
  console.log(`│ Archivos con problemas        │ ${String(summary.filesWithIssues).padEnd(24)} │`);
  console.log(`│ Total de vulnerabilidades     │ ${String(summary.totalVulnerabilities).padEnd(24)} │`);
  console.log(`│   🔴 Críticas                 │ ${String(summary.critical).padEnd(24)} │`);
  console.log(`│   🟠 Altas                    │ ${String(summary.high).padEnd(24)} │`);
  console.log(`│   🟡 Medias                   │ ${String(summary.medium).padEnd(24)} │`);
  console.log(`│   🔵 Bajas                    │ ${String(summary.low).padEnd(24)} │`);
  console.log(`│ Índice de Riesgo (Risk Score) │ ${String(summary.riskScore.toFixed(1) + ' / 10').padEnd(24)} │`);
  console.log(`│ Tiempo total de análisis      │ ${String(summary.durationMs + 'ms').padEnd(24)} │`);
  console.log(`├───────────────────────────────┼──────────────────────────┤`);

  const statusText = passed
    ? `${c.green}${c.bold}PASSED (Sin fallas críticas)${c.reset}`
    : `${c.red}${c.bold}FAILED (Umbral superado)${c.reset}`;
  console.log(`│ Resultado CI/CD               │ ${statusText.padEnd(33)}│`);
  console.log(`${c.bold}└──────────────────────────────────────────────────────────┘${c.reset}\n`);

  if (!passed) {
    console.log(`${c.red}${c.bold}✖ Fallo de seguridad:${c.reset} Se detectaron vulnerabilidades que superan el umbral '${options.failOn}'.`);
    console.log(`  ${c.dim}Código de salida: 1 (Build interrumpido para proteger el despliegue).${c.reset}\n`);
    return 1;
  } else {
    console.log(`${c.green}${c.bold}✔ Escaneo exitoso:${c.reset} El código cumple con las políticas de seguridad mínimas.`);
    console.log(`  ${c.dim}Código de salida: 0.${c.reset}\n`);
    return 0;
  }
}

// Ejecutar si se invoca directamente desde CLI
const isDirectCall = process.argv[1] && (
  process.argv[1].endsWith('/cli.ts') ||
  process.argv[1].endsWith('\\cli.ts') ||
  process.argv[1].endsWith('/cli.js') ||
  process.argv[1].endsWith('\\cli.js') ||
  process.argv[1].endsWith('/vulx') ||
  process.argv[1].endsWith('\\vulx') ||
  process.argv[1].endsWith('/vulx.js') ||
  process.argv[1].endsWith('\\vulx.js') ||
  process.argv[1].endsWith('bin/vulx') ||
  process.argv[1].endsWith('bin\\vulx')
);

if (isDirectCall) {
  runCli().then(code => {
    process.exit(code);
  }).catch(err => {
    console.error(`${c.red}Error fatal:${c.reset}`, err);
    process.exit(2);
  });
}
