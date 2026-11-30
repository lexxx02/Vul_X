import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  parseArgs,
  collectFiles,
  generateSarifReport,
  runCli,
  type FileAnalysisRecord
} from '../src/cli.js';

describe('VulX CLI — Scanner de Terminal para CI/CD y Desarrollo Local', () => {
  const sampleFilePath = path.resolve(process.cwd(), 'samples/login-service.js');
  const tempFiles: string[] = [];

  after(() => {
    // Limpieza de archivos temporales generados por los tests
    for (const file of tempFiles) {
      if (fs.existsSync(file)) {
        try {
          fs.unlinkSync(file);
        } catch {
          // ignore cleanup errors
        }
      }
    }
  });

  describe('1. Parser de argumentos (parseArgs)', () => {
    it('debe inicializar con los valores por defecto', () => {
      const opts = parseArgs(['node', 'vulx']);
      assert.equal(opts.target, '');
      assert.equal(opts.format, 'text');
      assert.equal(opts.failOn, 'critical');
      assert.equal(opts.includeRemediation, true);
      assert.equal(opts.deepScan, false);
      assert.equal(opts.quiet, false);
      assert.equal(opts.help, false);
      assert.equal(opts.version, false);
    });

    it('debe reconocer banderas de ayuda y version', () => {
      assert.equal(parseArgs(['node', 'vulx', '--help']).help, true);
      assert.equal(parseArgs(['node', 'vulx', '-h']).help, true);
      assert.equal(parseArgs(['node', 'vulx', '--version']).version, true);
      assert.equal(parseArgs(['node', 'vulx', '-v']).version, true);
    });

    it('debe parsear objetivo con comando "scan" y opciones avanzadas', () => {
      const opts = parseArgs([
        'node', 'vulx', 'scan', './src',
        '--format', 'sarif',
        '--output', 'results.sarif',
        '--fail-on', 'high',
        '--quiet',
        '--deep-scan',
        '--no-remediation'
      ]);

      assert.equal(opts.target, './src');
      assert.equal(opts.format, 'sarif');
      assert.equal(opts.output, 'results.sarif');
      assert.equal(opts.failOn, 'high');
      assert.equal(opts.quiet, true);
      assert.equal(opts.deepScan, true);
      assert.equal(opts.includeRemediation, false);
    });
  });

  describe('2. Recolección de archivos (collectFiles)', () => {
    it('debe retornar un array con el archivo individual si es compatible', () => {
      const files = collectFiles(sampleFilePath);
      assert.equal(files.length, 1);
      assert.equal(path.normalize(files[0]!), path.normalize(sampleFilePath));
    });

    it('debe lanzar error si la ruta no existe', () => {
      assert.throws(() => {
        collectFiles('ruta/inexistente/archivo_fantasma.js');
      }, /no existe/i);
    });

    it('debe explorar carpetas y recopilar archivos JS/TS válidos', () => {
      const files = collectFiles('samples');
      assert.ok(files.length >= 1);
      assert.ok(files.some(f => f.endsWith('login-service.js')));
    });
  });

  describe('3. Generación de reporte SARIF v2.1.0 (generateSarifReport)', () => {
    it('debe producir un esquema OASIS SARIF v2.1.0 válido con reglas y resultados', () => {
      const mockRecord: FileAnalysisRecord = {
        filePath: 'samples/test-vuln.js',
        code: 'const q = "SELECT * FROM users WHERE id = " + id;',
        result: {
          vulnerabilities: [
            {
              id: 'SQL_INJECTION',
              name: 'SQL Injection',
              severity: 'critical',
              description: 'Concatenación no segura en query SQL',
              recommendation: 'Usar consultas preparadas o parámetros vinculados',
              line: 1,
              column: 11,
              codeSnippet: 'const q = "SELECT * FROM users WHERE id = " + id;'
            }
          ],
          summary: {
            total: 1,
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            durationMs: 10
          }
        }
      };

      const mockSummary = {
        filesScanned: 1,
        filesWithIssues: 1,
        totalVulnerabilities: 1,
        critical: 1,
        high: 0,
        medium: 0,
        low: 0,
        durationMs: 10,
        riskScore: 8.0,
        passed: false
      };

      const sarif = generateSarifReport([mockRecord], mockSummary);

      assert.equal(sarif.version, '2.1.0');
      assert.ok(sarif.$schema.includes('sarif-schema-2.1.0.json'));
      assert.equal(sarif.runs.length, 1);

      const run = sarif.runs[0];
      assert.equal(run.tool.driver.name, 'VulX Security Analyzer');
      assert.equal(run.results.length, 1);

      const res = run.results[0];
      assert.equal(res.ruleId, 'SQL_INJECTION');
      assert.equal(res.level, 'error'); // critical/high mapean a 'error'
      assert.equal(res.locations[0].physicalLocation.artifactLocation.uri, 'samples/test-vuln.js');
      assert.equal(res.locations[0].physicalLocation.region.startLine, 1);
    });
  });

  describe('4. Ejecución del CLI (runCli)', () => {
    it('vulx --help debe retornar código de salida 0', async () => {
      const code = await runCli(['node', 'vulx', '--help']);
      assert.equal(code, 0);
    });

    it('vulx --version debe retornar código de salida 0', async () => {
      const code = await runCli(['node', 'vulx', '--version']);
      assert.equal(code, 0);
    });

    it('vulx sin argumentos debe fallar con código 2', async () => {
      const code = await runCli(['node', 'vulx']);
      assert.equal(code, 2);
    });

    it('vulx con ruta inválida debe fallar con código 2', async () => {
      const code = await runCli(['node', 'vulx', 'ruta/inexistente/no_existe.js']);
      assert.equal(code, 2);
    });

    it('debe detectar vulnerabilidades en samples/login-service.js y fallar con código 1 bajo política fail-on critical', async () => {
      const code = await runCli(['node', 'vulx', 'scan', sampleFilePath, '--fail-on', 'critical', '--quiet']);
      assert.equal(code, 1, 'Debe retornar 1 porque login-service.js contiene vulnerabilidades críticas');
    });

    it('debe retornar código 0 si se usa --fail-on none a pesar de encontrar vulnerabilidades', async () => {
      const code = await runCli(['node', 'vulx', 'scan', sampleFilePath, '--fail-on', 'none', '--quiet']);
      assert.equal(code, 0, 'Debe retornar 0 porque failOn es none');
    });

    it('debe exportar reporte JSON válido con flag --format json y --output', async () => {
      const outJson = path.resolve(process.cwd(), 'temp-test-report.json');
      tempFiles.push(outJson);

      const code = await runCli([
        'node', 'vulx', sampleFilePath,
        '--format', 'json',
        '--output', outJson,
        '--fail-on', 'none'
      ]);

      assert.equal(code, 0);
      assert.ok(fs.existsSync(outJson), 'El archivo JSON debe haberse creado');

      const content = JSON.parse(fs.readFileSync(outJson, 'utf8'));
      assert.ok(content.summary, 'Debe contener summary');
      assert.ok(content.summary.totalVulnerabilities > 0, 'Debe contener vulnerabilidades detectadas');
      assert.ok(Array.isArray(content.results), 'Debe contener lista de results');
    });

    it('debe exportar reporte SARIF válido con flag --format sarif y --output', async () => {
      const outSarif = path.resolve(process.cwd(), 'temp-test-report.sarif');
      tempFiles.push(outSarif);

      const code = await runCli([
        'node', 'vulx', sampleFilePath,
        '--format', 'sarif',
        '--output', outSarif,
        '--fail-on', 'none'
      ]);

      assert.equal(code, 0);
      assert.ok(fs.existsSync(outSarif), 'El archivo SARIF debe haberse creado');

      const sarifData = JSON.parse(fs.readFileSync(outSarif, 'utf8'));
      assert.equal(sarifData.version, '2.1.0');
      assert.ok(sarifData.runs[0].results.length > 0);
    });

    it('debe exportar reporte HTML ejecutivo con flag --format html y --output', async () => {
      const outHtml = path.resolve(process.cwd(), 'temp-test-report.html');
      tempFiles.push(outHtml);

      const code = await runCli([
        'node', 'vulx', sampleFilePath,
        '--format', 'html',
        '--output', outHtml,
        '--fail-on', 'none'
      ]);

      assert.equal(code, 0);
      assert.ok(fs.existsSync(outHtml), 'El archivo HTML debe haberse creado');

      const htmlContent = fs.readFileSync(outHtml, 'utf8');
      assert.ok(htmlContent.includes('<!DOCTYPE html>'));
      assert.ok(htmlContent.includes('VulX') || htmlContent.includes('VULX'));
    });
  });
});
