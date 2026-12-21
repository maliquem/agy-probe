# agy-probe

Inspetor forense nativo para Windows 11 em Rust puro (zero dependências C/C++ ou crate `cc`, compatível com `x86_64-pc-windows-gnullvm`) com interface de linha de comando e servidor MCP `stdio` compacto (`<300` tokens por resposta em modo padrão).

## Funcionalidades

- **`binary` / `probe_binary`:** Inspeção segura de executáveis e bibliotecas `PE32` (`x86`), `PE32+` (`x64`) e arquivos binários brutos. Calcula entropia de seções, lista tabelas de importação/exportação, valida recursivamente DLLs respeitando `SysWOW64` vs. `System32` e conjuntos virtuais `api-ms-win-*`/`ext-ms-win-*`, detectando `MISSING_DLL` (`0xC0000135`), `ARCH_MISMATCH` (`0xC000007B`), `MISSING_EXPORT` (`0xC0000139`), `PROXY_DLL_OVERRIDE` e diferenças estruturadas byte a byte (`--compare-with`).
- **`run` / `probe_run`:** Executor oculto e mudo (`SW_HIDE`, `CREATE_NO_WINDOW`, `SDL_AUDIODRIVER=dummy` e `Job Object` com `KILL_ON_JOB_CLOSE`, sem janelas `WerFault.exe` nem roubo de foco) sob loop nativo da **Win32 Debug API (`WaitForDebugEvent`)**. Captura `stdout`, `stderr`, `OutputDebugStringA/W`, módulos carregados e, em caso de crash ou timeout, extrai `módulo+0xRVA`, registradores (`GetThreadContext` x64 e `Wow64GetThreadContext` x86) e pilha de chamadas com resolução dinâmica de símbolos via `dbghelp.dll`.
- **`window` / `probe_window`:** Enumera janelas (`HWND`) por `pid`, título ou classe, identifica janelas travadas (`IsHungAppWindow`), captura PNG offscreen via `PrintWindow` (`PW_RENDERFULLCONTENT`) sem alterar o foco da área de trabalho e permite envio isolado de `PostMessageW` (`WM_CLOSE` ou tecla virtual) mais verificação opcional com `agy-vision`.
- **`mcp`:** Servidor JSON-RPC 2.0 sobre `stdin`/`stdout` com detecção automática de framing por quebra de linha (NDJSON) ou `Content-Length`.

## Uso rápido

```powershell
# Inspecionar binário PE e validar cadeia de DLLs
agy-probe binary --path .\jogo.exe

# Executar processo oculto/mudo sob depurador forense com timeout de 15s
agy-probe run --exe .\jogo.exe --timeout-ms 15000 -- --qa-dump

# Capturar janela offscreen por PID sem roubar foco
agy-probe window --pid 12345 --capture-png .\captura.png

# Iniciar servidor MCP stdio
agy-probe mcp
```
