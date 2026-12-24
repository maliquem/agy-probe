# agy-probe

Inspetor forense e automação UIA sem roubo de foco para Windows 11 em Rust puro (zero dependências C/C++ ou crate `cc`, compatível com `x86_64-pc-windows-gnullvm`) com interface de linha de comando e servidor MCP `stdio` compacto (`<300` tokens por resposta em modo padrão).

## Funcionalidades

- **`binary` / `probe_binary`:** Inspeção segura de executáveis e bibliotecas `PE32` (`x86`), `PE32+` (`x64`) e arquivos binários brutos. Calcula entropia de seções, lista tabelas de importação/exportação, valida recursivamente DLLs respeitando `SysWOW64` vs. `System32` e conjuntos virtuais `api-ms-win-*`/`ext-ms-win-*`, detectando `MISSING_DLL` (`0xC0000135`), `ARCH_MISMATCH` (`0xC000007B`), `MISSING_EXPORT` (`0xC0000139`), `PROXY_DLL_OVERRIDE` e diferenças estruturadas byte a byte (`--compare-with`).
- **`run` / `probe_run`:** Executor oculto e mudo (`SW_HIDE`, `CREATE_NO_WINDOW`, `SDL_AUDIODRIVER=dummy` e `Job Object` com `KILL_ON_JOB_CLOSE`, sem janelas `WerFault.exe` nem roubo de foco) sob loop nativo da **Win32 Debug API (`WaitForDebugEvent`)**. Captura `stdout`, `stderr`, `OutputDebugStringA/W`, módulos carregados e, em caso de crash ou timeout, extrai `módulo+0xRVA`, registradores (`GetThreadContext` x64 e `Wow64GetThreadContext` x86) e pilha de chamadas com resolução dinâmica de símbolos via `dbghelp.dll`.
- **`window` / `probe_window`:** Enumera janelas (`HWND`) por `pid`, título ou classe, identifica janelas travadas (`IsHungAppWindow`), captura PNG offscreen via `PrintWindow` (`PW_RENDERFULLCONTENT`) sem alterar o foco da área de trabalho e permite envio isolado de `PostMessageW` (`WM_CLOSE` ou tecla virtual) mais verificação opcional com `agy-vision`.
- **`ui-tree` / `probe_ui_tree`:** Inspeciona a árvore de acessibilidade nativa do Windows via COM `IUIAutomation` (`CLSID_CUIAutomation8` com fallback para `CLSID_CUIAutomation`) sem roubar foco, mantendo referências `@s<snap>:e<id>` exclusivamente em ring buffer em memória (16 snapshots, **zero arquivos de tela gravados em disco**). Janelas GPU/customizadas (`<3` controles UIA cliente) recebem `gpu_rendered_hint: true` com captura offscreen `PrintWindow` + verificação opcional `agy-vision`.
- **`ui-act` / `probe_ui_act`:** Aciona controles nativos sem foco (`get_value`, `inspect`, `invoke`/`click`, `set_value`, `toggle`, `select`, `expand`, `collapse`, `post_key`) por referência `@s<snap>:e<id>` ou seletores stateless, com guarda `POLICY_DENIED` contra auto-injeção em terminais, IDEs e navegadores (sobrescrita explícita via `--allow-restricted-target`).
- **`mcp`:** Servidor JSON-RPC 2.0 sobre `stdin`/`stdout` expondo as 5 ferramentas (`probe_binary`, `probe_run`, `probe_window`, `probe_ui_tree`, `probe_ui_act`) com detecção automática de framing por quebra de linha (NDJSON) ou `Content-Length`.

## Uso rápido

```powershell
# Inspecionar binário PE e validar cadeia de DLLs
agy-probe binary --path .\jogo.exe

# Executar processo oculto/mudo sob depurador forense com timeout de 15s
agy-probe run --exe .\jogo.exe --timeout-ms 15000 -- --qa-dump

# Capturar janela offscreen por PID sem roubar foco
agy-probe window --pid 12345 --capture-png .\captura.png

# Inspecionar árvore UIA sem foco (zero snapshot em disco)
agy-probe ui-tree --title "MeuApp" --interactive-only

# Acionar controle sem roubar foco (stateless ou por @s1:eN via MCP)
agy-probe ui-act --action invoke --title "MeuApp" --role button --name "Aplicar"

# Iniciar servidor MCP stdio
agy-probe mcp
```
