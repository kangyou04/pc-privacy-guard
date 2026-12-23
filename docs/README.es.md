<p align="center">
  <img src="../assets/icon_preview.png" width="84" alt="PC Privacy Guard Icon" />
</p>

<h1 align="center">PC Privacy Guard (Español)</h1>

<p align="center">
  <strong>Monitor de Privacidad, Control USB y Red Local (LAN) en Tiempo Real para Windows — Sin Dependencias</strong><br/>
  Construido únicamente con la biblioteca estándar de Python 3.12 + APIs oficiales de Windows
</p>

<p align="center">
  <a href="../README.md">English</a> |
  <a href="README.ko.md">한국어</a> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.zh.md">中文</a> |
  <b>Español</b>
</p>

---

## Capturas de Pantalla

![Panel de Alerta en Vivo](../promo_shots/01_live_alert_ko.png)
![Gestión de Permisos](../promo_shots/02_allowlist_ko.png)

---

## Cómo Instalar y Ejecutar

### Opción 1: Instalador Windows en 1 Clic (`PCPrivacyGuard-Setup.exe` · No requiere Python · Recomendado)
1. Descarga **`PCPrivacyGuard-Setup.exe`** desde [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) y haz doble clic.
2. Sigue el asistente (**Siguiente → Instalar**): crea accesos directos en Escritorio y Menú Inicio, opción de inicio automático con Windows y desinstalación en 1 clic desde **Aplicaciones instaladas** (sin descomprimir ni UAC).

### Opción 2: ZIP Portable (`PCPrivacyGuard-Windows.zip`)
1. Descarga **`PCPrivacyGuard-Windows.zip`** desde [Releases](https://github.com/kangyou04/pc-privacy-guard/releases), descomprímelo y ejecuta **`PCPrivacyGuard.exe`**.

> **Aviso sobre Windows SmartScreen ("Windows protegió su PC")**  
> Al ser un proyecto open-source independiente sin certificado comercial de firma de código, Windows puede mostrar una advertencia la primera vez. Haz clic en **Más información → Ejecutar de todas formas**.  
> Todos los instaladores y ejecutables se compilan automáticamente en **GitHub Actions** desde este código público (0 dependencias externas) junto con `SHA256SUMS.txt` para verificación.

### Opción 3: Ejecutar desde el código fuente (Python 3.10+)
1. Descarga el ZIP desde **Code → Download ZIP** y descomprímelo.
2. Haz doble clic en **`install_and_run.bat`** (crea un acceso directo en el escritorio). Para desinstalar, ejecuta **`uninstall.bat`**.

---

## Funciones Principales

- **Monitoreo de Micrófono y Cámara en Vivo**: Alerta inmediata ante apps o navegadores no permitidos, con permisos granulares por app y dominios verificados desde la barra de direcciones (bloquea falsificación de títulos).
- **Mini Widget Flotante y Cierre Forzado en 1 Clic**: Parpadea **completamente en rojo** ante alertas; haz clic en **Ver** para inspeccionar el motivo y **Forzar cierre**, **Bloquear Firewall**, **Permitir app** o **Aprobar/Bloquear USB**.
- **Control USB con PIN de Administrador y Registro Detallado (CSV)**: Detecta conexión USB y copia de archivos en tiempo real; permite aprobación temporal (10/30/60 min) con PIN cifrado (PBKDF2 + bloqueo tras 5 fallos) y registra **hora, unidad, archivo/ruta, tamaño y motivo** exportable a CSV.
- **Archivos Canario Ocultos Permanentes y Carpetas Sensibles**: Coloca automáticamente archivos señuelo ocultos (`.pg_canary_aws_keys.env`, etc.) en Escritorio y Documentos; si ransomware, stealers o gusanos IA los modifican, cifran o borran, activa una alerta crítica al instante (0% falsos positivos). Además monitorea archivos ZIP, claves y picos de subida.
- **Red Externa · Accesos LAN · Puertos Dev/IA Expuestos (`0.0.0.0`) · Inicio**: Detecta conexiones entrantes LAN (RDP/SMB/SSH) y alerta al instante si servidores locales como Vite (`5173`), SGLang (`30000`), Ollama (`11434`) o ComfyUI (`8188`) se abren en `0.0.0.0` en lugar de `127.0.0.1`.
- **Escaneo en Tiempo Real de Descargas (`Downloads`)**: Inspecciona en ~1s los archivos descargados directamente desde el navegador — revisa el interior de `.zip` sin descomprimir (`.exe`/scripts/hooks IA/macros VBA/droppers), documentos con macros (`.docm`/`.xlsm`/`.pptm`) y modelos Pickle de riesgo (`.pt`/`.ckpt`/`.pkl`) antes de abrirlos.
- **Monitor en Tiempo Real de IoC Infostealer y Archivo `hosts` de Windows**: Detecta procesos y artefactos conocidos de infostealers (LeaderboardCoup) en `%LOCALAPPDATA%` con cierre forzado en 1 clic, y alerta al instante ante modificaciones no autorizadas del archivo `hosts` de Windows.
- **5 Idiomas Integrados**: `한국어`, `English`, `日本語`, `中文`, `Español`.
- **Ventana Independiente · Alerta Central · Contacto Integrado**: Se abre en una ventana dedicada sin pestañas del navegador, permite activar una alerta automática en el centro de la pantalla y enviar sugerencias al desarrollador (`kangyou04@naver.com`).
- **Escaneo de Seguridad Automático con Trivy (CI)**: Cada commit en `main` y cada compilación de Windows EXE pasa automáticamente por **Aqua Security Trivy** (vulnerabilidades, secretos filtrados y errores de configuración HIGH/CRITICAL) antes de publicarse.

---

## Limitaciones Honestas

- **No sustituye a un antivirus (como Windows Defender)**: Úsalo como capa complementaria de visibilidad y privacidad para apps legítimas, herramientas de IA, navegadores y copias USB.
- **Modo usuario (Ring 3, 1–2s)**: Detecta e informa al instante tras el evento para actuar en 1 clic, sin utilizar drivers de kernel invasivos.
- **Tráfico HTTPS y fugas mínimas de solo lectura**: No descifra paquetes HTTPS ni puede detectar malware avanzado que solo lea pocos KB en <0.3s sin modificar archivos.
- **Permisos de Administrador**: El bloqueo en el Firewall de Windows y el modo `WriteProtect` del sistema para USB requieren ejecución como Administrador.


## Licencia (License)

**Software Gratuito · Código Disponible (Prohibida su Monetización y Reventa)** — consulta [LICENSE](../LICENSE).

- **Uso gratuito permitido**: gratis para uso personal y uso interno dentro de empresas u organizaciones para proteger sus propios equipos.
- **Estrictamente prohibido sin permiso previo por escrito**: vender, revender, cobrar por descargas o suscripciones, distribuir con adware o empaquetar este software (o versiones derivadas) dentro de un producto comercial o servicio de pago.


---

## Usar Solo la Skill de Seguridad para Agentes IA (`SKILL.md` · Win / macOS / Linux)

Si no necesitas la app de Windows y solo quieres la **skill de auditoría previa** para tu agente IA, copia únicamente `SKILL.md`:

- **En este repositorio:** [`skills/external-repo-preflight-audit/SKILL.md`](../skills/external-repo-preflight-audit/SKILL.md)
- **Repositorio dedicado:** https://github.com/kangyou04/ai-preflight-audit-skill
- **Qué verifica:** árbol remoto en GitHub antes de clonar (`gh api`), hooks de IA/MCP/Unicode oculto/droppers (`surge.sh`, `irm|iex`), ofuscación y robo de credenciales en código fuente, y modelos de Hugging Face (Pickle RCE, `auto_map`, `chat_template` SSTI).

| Herramienta IA | Ruta de destino |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<tu-proyecto>/.cursor/rules/external-repo-preflight-audit.mdc` |
