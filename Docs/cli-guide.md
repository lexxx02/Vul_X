# VulX CLI — Guía de Integración para CI/CD y Desarrollo Local

> **VulX Security Scanner v1.0.0** · CLI de análisis estático (SAST) con soporte IA, reportes multi-formato y control de umbrales para pipelines de CI/CD.

---

## Índice

1. [Instalación](#instalación)
2. [Uso básico](#uso-básico)
3. [Argumentos y opciones](#argumentos-y-opciones)
4. [Formatos de salida](#formatos-de-salida)
5. [Control de umbrales (fail-on)](#control-de-umbrales-fail-on)
6. [Integración con GitHub Actions](#integración-con-github-actions)
7. [Integración con GitLab CI](#integración-con-gitlab-ci)
8. [Integración con npm scripts](#integración-con-npm-scripts)
9. [Ejemplos prácticos](#ejemplos-prácticos)
10. [Códigos de salida](#códigos-de-salida)

---

## Instalación

### Desde el repositorio (desarrollo)

```bash
git clone https://github.com/lexxx02/Vul_X.git
cd Vul_X
npm install
```

Una vez instalado, el CLI queda disponible como comando local mediante:

```bash
npx vulx --help
# o bien con el script de npm
npm run scan -- ./src
```

### Como paquete global (producción)

```bash
npm install -g .
vulx --help
```

---

## Uso básico

```bash
vulx [scan] <ruta-archivo-o-carpeta> [opciones]
```

### Escanear un archivo

```bash
vulx scan ./samples/login-service.js
```

### Escanear un proyecto completo

```bash
vulx scan ./src
```

### Con el script de npm

```bash
npm run scan -- ./samples/login-service.js
```

---

## Argumentos y opciones

| Opción | Alias | Descripción | Valor por defecto |
|---|---|---|---|
| `<ruta>` | — | Archivo o carpeta a auditar | Requerido |
| `--format <tipo>` | `-f` | Formato de salida: `text`, `json`, `html`, `sarif` | `text` |
| `--output <archivo>` | `-o` | Guarda el reporte en el archivo indicado | — |
| `--fail-on <nivel>` | — | Nivel de severidad que activa el fallo: `critical`, `high`, `medium`, `low`, `none` | `critical` |
| `--deep-scan` | — | Activa análisis semántico profundo con modelo IA local (Ollama) | `false` |
| `--no-remediation` | — | Desactiva el enriquecimiento de parches para acelerar el escaneo | `false` |
| `--quiet` | `-q` | Modo silencioso: muestra sólo el resumen final | `false` |
| `--version` | `-v` | Muestra la versión del CLI | — |
| `--help` | `-h` | Muestra esta ayuda | — |

---

## Formatos de salida

### `text` (por defecto)

Salida coloreada en terminal con contexto completo de cada vulnerabilidad, fragmento de código afectado, diff de remediación y tabla resumen final.

```bash
vulx scan ./src
```

### `json`

Exporta un objeto JSON estructurado con `summary`, `timestamp` y array `results` por archivo.

```bash
vulx scan ./src --format json --output results.json
```

**Estructura del JSON:**

```json
{
  "vulxVersion": "1.0.0",
  "timestamp": "2026-11-30T14:00:00.000Z",
  "summary": {
    "filesScanned": 3,
    "totalVulnerabilities": 5,
    "critical": 2,
    "high": 1,
    "medium": 1,
    "low": 1,
    "riskScore": 7.5,
    "passed": false
  },
  "results": [
    {
      "file": "src/userRepository.js",
      "vulnerabilities": [...]
    }
  ]
}
```

### `sarif`

Genera un reporte **OASIS SARIF v2.1.0** compatible con GitHub Code Scanning, Azure DevOps y otras plataformas.

```bash
vulx scan ./src --format sarif --output results.sarif
```

### `html`

Genera un reporte ejecutivo HTML autónomo (sin dependencias externas) listo para compartir o adjuntar en tickets.

```bash
vulx scan ./src --format html --output auditoria-$(date +%Y%m%d).html
```

---

## Control de umbrales (fail-on)

La opción `--fail-on` controla cuándo el CLI retorna **exit code 1** (fallo de build). Esto es fundamental para pipelines de CI/CD.

| Valor | Comportamiento |
|---|---|
| `critical` (default) | Falla sólo si hay vulnerabilidades **críticas** |
| `high` | Falla si hay vulnerabilidades **altas o críticas** |
| `medium` | Falla si hay vulnerabilidades **medias, altas o críticas** |
| `low` | Falla ante cualquier vulnerabilidad |
| `none` | Nunca falla, útil para modo auditoría sin bloquear el build |

```bash
# Bloquear el build ante cualquier vulnerabilidad alta o crítica
vulx scan ./src --fail-on high

# Generar reporte sin bloquear el pipeline
vulx scan ./src --format json --output report.json --fail-on none
```

---

## Integración con GitHub Actions

Crea el archivo `.github/workflows/vulx-scan.yml` en tu repositorio:

```yaml
name: VulX Security Scan

on:
  push:
    branches: [ main, develop, roland ]
  pull_request:
    branches: [ main ]

jobs:
  security-scan:
    name: Static Security Analysis (SAST)
    runs-on: ubuntu-latest

    steps:
      - name: Checkout código
        uses: actions/checkout@v4

      - name: Configurar Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '22'
          cache: 'npm'

      - name: Instalar dependencias
        run: npm ci

      - name: Ejecutar VulX Security Scan
        run: npx tsx src/cli.ts scan ./src --format sarif --output results.sarif --fail-on high
        # Exit code 1 bloquea automáticamente el pipeline si hay vuln. altas o críticas

      - name: Subir resultados a GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()   # Subir incluso si el scan falla
        with:
          sarif_file: results.sarif
          category: vulx-sast

      - name: Generar reporte HTML ejecutivo
        if: always()
        run: npx tsx src/cli.ts scan ./src --format html --output vulx-report.html --fail-on none

      - name: Guardar reporte como artefacto
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: vulx-security-report
          path: vulx-report.html
          retention-days: 30
```

### Resultado esperado en el PR

- ✅ Si no hay vulnerabilidades altas/críticas → build verde, deploy continúa
- ❌ Si hay vulnerabilidades altas/críticas → build rojo, bloquea el merge
- 📊 Reporte SARIF visible en la pestaña **Security → Code Scanning** del repositorio
- 📄 Reporte HTML descargable en la pestaña **Actions → Artifacts**

---

## Integración con GitLab CI

```yaml
# .gitlab-ci.yml
stages:
  - security

vulx-security-scan:
  stage: security
  image: node:22-alpine
  script:
    - npm ci
    - npx tsx src/cli.ts scan ./src --format json --output gl-sast-report.json --fail-on high
  artifacts:
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.json
    when: always
    expire_in: 30 days
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main"'
```

---

## Integración con npm scripts

`package.json` ya incluye el script `scan`:

```json
{
  "scripts": {
    "scan": "tsx src/cli.ts scan",
    "scan:ci": "tsx src/cli.ts scan ./src --fail-on high --quiet",
    "scan:report": "tsx src/cli.ts scan ./src --format html --output vulx-report.html --fail-on none"
  }
}
```

Uso:

```bash
npm run scan -- ./samples/login-service.js
npm run scan:ci
npm run scan:report
```

---

## Ejemplos prácticos

```bash
# 1. Escaneo rápido de un archivo con salida coloreada
vulx scan ./samples/login-service.js

# 2. Escaneo del proyecto completo, falla si hay vuln. altas o críticas
vulx scan ./src --fail-on high

# 3. Reporte ejecutivo HTML para el cliente
vulx scan ./src --format html --output reporte-auditoria.html --fail-on none

# 4. Reporte SARIF para GitHub Code Scanning
vulx scan ./src --format sarif --output results.sarif

# 5. Reporte JSON para integración con dashboards o SIEM
vulx scan ./src --format json --output results.json --fail-on none

# 6. Modo silencioso para pipelines (sólo resumen + exit code)
vulx scan ./src --quiet --fail-on critical

# 7. Análisis profundo con IA local (requiere Ollama corriendo)
vulx scan ./src --deep-scan --format text
```

---

## Códigos de salida

| Código | Significado |
|---|---|
| `0` | Escaneo exitoso — sin vulnerabilidades que superen el umbral configurado |
| `1` | Fallo de seguridad — se detectaron vulnerabilidades sobre el umbral `--fail-on` |
| `2` | Error de uso — argumento inválido, ruta inexistente, o problema interno |

> **Nota para CI/CD:** Los pipelines de GitHub Actions, GitLab CI y Jenkins interpretan exit code `1` como fallo automáticamente, interrumpiendo el build y bloqueando el despliegue sin configuración adicional.

---

## Tipos de vulnerabilidades detectadas

VulX detecta las siguientes categorías mediante análisis AST estático:

| ID | Nombre | Severidad |
|---|---|---|
| `DOM_XSS` | Manipulación insegura del DOM (Cross-Site Scripting) | 🔴 Critical |
| `SQL_INJECTION` | Inyección SQL por concatenación directa | 🔴 Critical |
| `HARDCODED_SECRET` | Credenciales o secretos en código fuente | 🟠 High |
| `COMMAND_INJECTION` | Inyección de comandos del sistema operativo | 🔴 Critical |
| `PATH_TRAVERSAL` | Recorrido de rutas arbitrario | 🟠 High |
| `EVAL_USAGE` | Uso peligroso de `eval()` | 🟡 Medium |

---

*Generado por el equipo VulX · Rama `roland` · Roland Sandoval*
