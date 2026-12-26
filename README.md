# agy-probe

Inspetor forense, driver headless de smoke-test e automação UIA sem roubo de foco para Windows 11 em Rust puro (zero dependências C/C++ ou crate `cc`, compatível com `x86_64-pc-windows-gnullvm`), com CLI e servidor MCP `stdio` de alta economia de tokens (`<1200` bytes / `<300` tokens por resposta compacta).

## Capacidades (7 Ferramentas MCP + CLI)

- **`binary` / `probe_binary`:** Inspeção segura de binários `PE32` (`x86`), `PE32+` (`x64`) e arquivos brutos. Extrai cabeçalhos, flags de compatibilidade/segurança (`LAA`, `ASLR`, `DEP/NX`, `CFG`, `.NET`), `CodeView` PDB (`RSDS`/`NB10`), `RT_MANIFEST` (DPI/UAC/`longPathAware`), `GameProfile` (D3D/OpenGL/Vulkan/SDL/XAudio/XInput/packers), entropia de seções, imports regulares + delay-load, resolução recursiva com cache global de DLLs (`MISSING_DLL`, `ARCH_MISMATCH`, `MISSING_EXPORT`, `PROXY_DLL_OVERRIDE`, `PROXY_SELF_FORWARD_LOOP`), scanner SWAR de padrões IDA com wildcards (`--scan-pattern`) e diff binário (`--compare-with`).
- **`dir-audit` / `probe_dir_audit`:** Auditoria completa de pastas de jogos e recompilações estáticas (`.exe`, `.dll`, `.asi`), detectando mistura x86/x64, plugins `.asi`, proxies locais, dependências ausentes, executáveis 32-bit sem `LARGE_ADDRESS_AWARE`, disponibilidade de PDBs e `GameProfile` agregado.
- **`run` / `probe_run`:** Executor oculto e mudo (`SW_HIDE`, `CREATE_NO_WINDOW`, `BELOW_NORMAL_PRIORITY_CLASS` por padrão, `SDL_AUDIODRIVER=dummy`/`ALSOFT_DRIVERS=null` + mute WASAPI por PID, e `Job Object` com `KILL_ON_JOB_CLOSE`, sem popups `WerFault.exe` nem roubo de foco) sob a **Win32 Debug API**. Inclui smoke driver integrado (`--wait-for-window-ms`, `--smoke-key`, captura offscreen `--client-only` + diff contra golden PNG + detecção de frame congelado `--motion-check-ms`, `--close-after-smoke`), `StackWalk64` com arquivo/linha via `dbghelp.dll`, bytes ao redor do IP, demangling RTTI de exceções C++ MSVC, telemetria de CPU/RAM/GDI/handles, triagem determinística e asserções declarativas (`--expect-*`).
- **`window` / `probe_window`:** Enumera janelas (`HWND`) com DPI, proporção de aspecto e modo (`windowed`/`maximized`/`borderless_fullscreen`), aguarda janela (`--wait-for-window-ms`), captura offscreen via `PrintWindow` (com recorte `--client-only`, `PixelMetrics` sem custo de visão por IA, detecção de letterbox/pillarbox, dHash, comparação contra golden PNG `--compare-with-png` e detecção de congelamento `--motion-check-ms`) e envia mensagens isoladas (`PostMessageW`) + verificação opcional `agy-vision`.
- **`ui-tree` / `probe_ui_tree`:** Inspeciona a árvore UI Automation via COM `IUIAutomation` com `IUIAutomationCacheRequest` em único IPC sem roubar foco, mantendo refs `@s<snap>:e<id>` exclusivamente em ring buffer em memória (16 snapshots, zero arquivos de tela em disco). Suporta diff incremental entre snapshots (`--diff-from-snapshot`, `--diff-only`) e fallback offscreen para janelas GPU/customizadas (`gpu_rendered_hint`).
- **`ui-act` / `probe_ui_act`:** Executa ações UIA/Win32 sem foco (`get_value`, `inspect`, `invoke`, `click`, `set_value`, `set_range_value`, `scroll`, `wait_for`, `toggle`, `select`, `expand`, `collapse`, `post_key`) por ref ou seletores stateless, com asserções em `wait_for` (`--expect-name`, `--expect-value`, `--expect-toggle-state`, `--expect-enabled`) e guarda `POLICY_DENIED` contra auto-injeção em terminais/IDEs/navegadores.
- **`ui-batch` / `probe_ui_batch`:** Executa sequências multi-etapa de ações UIA sem foco em uma única sessão COM (`--json` ou `--file`), compartilhando seletores padrão e política `POLICY_DENIED`.
- **`mcp`:** Servidor JSON-RPC 2.0 `stdio` (detecção automática de NDJSON ou `Content-Length`) expondo as 7 ferramentas com resumo compacto `<1200` bytes em `content[0].text` e relatório completo em `structuredContent`.

## Uso rápido

```powershell
# Inspecionar binário PE, validar cadeia de DLLs e buscar padrão de bytes IDA
agy-probe binary --path .\jogo.exe --scan-pattern "48 8B ?? ?? 48 85 C0"

# Auditar pasta de jogo ou recompilação estática (x86/x64, LAA, proxies, PDBs)
agy-probe dir-audit --dir .\meu_jogo --recursive

# Smoke test headless completo com captura offscreen do cliente e asserções
agy-probe run --exe .\jogo.exe --wait-for-window-ms 5000 --client-only --motion-check-ms 80 --close-after-smoke --expect-no-crash --expect-window-not-blank --expect-no-letterbox

# Capturar cliente da janela sem foco e comparar com imagem golden
agy-probe window --pid 12345 --client-only --compare-with-png .\golden.png --diff-png .\diff.png

# Inspecionar árvore UIA e calcular diff incremental em memória
agy-probe ui-tree --title "MeuLauncher" --interactive-only
agy-probe ui-tree --title "MeuLauncher" --diff-from-snapshot 1 --diff-only

# Aguardar estado e acionar lote de ações UIA sem roubar foco
agy-probe ui-act --action wait_for --title "MeuLauncher" --role text --expect-name "Pronto" --wait-timeout-ms 3000
agy-probe ui-batch --file .\steps.json

# Iniciar servidor MCP stdio (7 ferramentas)
agy-probe mcp
```
