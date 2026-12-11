# Cenário 05: Persistência e execução via tarefa agendada (`T1053.005`)

| Campo | Valor |
|---|---|
| Data das execuções | `2026-12-10` (Rodada 1 — Baseline nativo; Calibração pós-GPO/coleta; Rodada 2 — Validação ao vivo das 5 regras + limpeza pós-60 s) |
| Técnicas (MITRE ATT&CK) | `T1053.005`: Scheduled Task/Job: Scheduled Task (Persistence / Execution / Privilege Escalation) · `T1059`: Command and Scripting Interpreter · `T1021`: Remote Services · `T1070`: Indicator Removal |
| Origem | Local na `WIN11-CLI01` (`SOCLAB\Administrator`, simulando persistência pós-exploração) e remoto a partir do `KALI01` (`10.10.10.66`, autenticando como `SOCLAB\bruno.costa`, Administrador local na `WIN11-CLI01`) |
| Alvo | `WIN11-CLI01` (`10.10.10.100`, Windows 11 Pro no domínio `soclab.local`) — com auditoria e coleta também padronizadas no `DC01` (`10.10.10.10`) |
| Método de detecção | Windows Security `4698`/`4699` (`Audit Other Object Access Events`), canal `Microsoft-Windows-TaskScheduler/Operational` filtrado via XPath (`106`, `140`, `141`, `142`), Sysmon Event ID `1` (`schtasks.exe`) + **análise heurística** customizada no Wazuh (`100560`–`100564`, níveis `8` a `12`) + correlação com regras do Cenário 04 (`100550`/`100551`) e Suricata `8.0.3` (`WEB01`) |
| Severidade avaliada | **Crítica** (persistência local indetectada no baseline via CLI e PowerShell/COM + execução remota efêmera como `NT AUTHORITY\SYSTEM` via RPC `\pipe\atsvc`) |
| Status do cenário | **Concluído** (Rodadas 1 e 2 executadas; todas as 5 regras `100560`–`100564` validadas ao vivo com `0` falsos positivos e latência `1.002–1.206 ms`) |

---

## 1. Resumo

Foi simulada a técnica **`T1053.005` (Scheduled Task)** cobrindo **três superfícies reais** de abuso do Agendador de Tarefas do Windows em ambiente controlado: **(A)** criação local por linha de comando (`schtasks.exe`), **(B)** criação local via API CIM/COM do PowerShell (`Register-ScheduledTask`, sem invocar `schtasks.exe`) e **(C)** criação, execução como `NT AUTHORITY\SYSTEM` e exclusão imediata de tarefa remota efêmera a partir do `KALI01` via RPC (`impacket-atexec` sobre `\pipe\atsvc`).

O experimento expôs lacunas combinadas de auditoria do Windows, coleta do agente e regras nativas do Wazuh `4.14.10`, todas fechadas com validação ao vivo via **análise heurística**:

1. **Rodada 1 — Baseline nativo (`2026-12-10`, `14:20:37`–`14:24:42`):**
   - **Ponto cego total na persistência local (Testes 1A e 1B):** tanto a criação/execução via `schtasks.exe` (`SOCLab-Task-CLI`, às `14:20:37`) quanto via PowerShell `Register-ScheduledTask` (`SOCLab-Task-PS`, às `14:21:16`) geraram **`0` alertas no SIEM**. O Sysmon registrou localmente o `Event ID 1` de `schtasks.exe` (`PID 7076` e `PID 4056`) e o canal `Microsoft-Windows-TaskScheduler/Operational` registrou localmente o `Event ID 106` para ambas as tarefas, mas nada virou alerta no Wazuh.
   - **Ausência total de `T1053.005` na execução remota (Teste 1C):** o `impacket-atexec` (`14:24:28`) criou, executou como `autoridade nt\sistema` (`whoami`) e deletou a tarefa efêmera `\UaVjzpjC` no mesmo segundo (`14:24:38` no log local `TaskScheduler/Operational`: `106` + `141`). No SIEM dispararam apenas as regras já criadas no Cenário 04 (`100550` nível `8`, `3`× `100551` nível `10`), duas regras nativas de Sysmon em nível baixo (`92052` nível `4` e `92032` nível `3`) e `3`× `86601` (`ET INFO NTLM`) na `WEB01` — **`0` alertas indicando criação ou exclusão de tarefa agendada**.
   - **Causas raiz comprovadas:** *(i)* subcategoria *Other Object Access Events* em **`Sem Auditoria`** na `WIN11-CLI01` (impedindo `Event ID 4698`/`4699`/`4702`); *(ii)* canal `Microsoft-Windows-TaskScheduler/Operational` ativo no Windows (`15.786` registros), mas **ausente do `ossec.conf`**; e *(iii)* **zero regras nativas** para `schtasks.exe`, `4699` ou `4702` no ruleset do Wazuh `4.14.10`.
2. **Remediação e calibração empírica (`14:37`–`14:48`):**
   - Habilitada `Object Access → Audit Other Object Access Events` (*Success and Failure*) em *Advanced Audit Policy Configuration* na `GPO-SOC-Auditoria-Avancada` (`DC01` e `WIN11-CLI01`, preservando `Audit Logon` e `Audit File Share`).
   - Adicionada coleta filtrada por XPath ([`agent-localfile-taskscheduler.xml`](../configs/wazuh/agent-localfile-taskscheduler.xml)) apenas para eventos de ciclo de vida (`106`, `140`, `141`, `142`), evitando ingestão de milhares de eventos rotineiros (`100`/`102`/`200`/`201`).
   - A micro-calibração (`SOCLab-Calib`, `14:38:15`–`14:38:19`) revelou dois problemas adicionais no ruleset padrão: as regras `67014`/`67015` (nível `3`) exibem descrição vazia **`"Task Scheduler: ."`** por referenciarem `$(win.eventdata.message)` inexistente, e o `Event ID 4699` (exclusão) morre silenciosamente em `60103` (`level="0"`).
   - Criado e instalado [`t1053_scheduled_task_rules.xml`](../detections/wazuh/t1053_scheduled_task_rules.xml) no `SIEM01` (`100560`–`100564`), aprovado limpo no `wazuh-analysisd -t`.
3. **Rodada 2 — Validação ao vivo e limpeza pós-60 s (`14:50:52`–`14:55:04`):**
   - **Todas as 5 regras de análise heurística (`100560`–`100564`) dispararam ao vivo com `0` falsos positivos e latência ponta a ponta de `1.002–1.206 ms`:**
     - **`100560` (nível `8`):** `1`× na tarefa simples `SOCLab-Task-Benign` (`1.002 ms`).
     - **`100561` (nível `10`):** `3`× nas tarefas com interpretador/caminho suspeito (`SOCLab-Task-CLI` via `schtasks` em `1.007 ms`, `SOCLab-Task-PS` via PowerShell em `1.090 ms` e `\AEjONKVI` remota em `1.056 ms`), promovendo `100560` sem duplicação.
     - **`100562` (nível `8`, Sysmon):** `2`× apenas onde `schtasks.exe /create` foi invocado (`1.075–1.206 ms`) e `0`× no PowerShell (evidenciando na prática a limitação de depender apenas de processo).
     - **`100564` (nível `12`, correlação efêmera):** `1`× na tarefa remota `\AEjONKVI` criada e excluída em **`28,7 ms`** no Windows (alerta gerado em **`1.075 ms`**), integrada a `100550` (nível `8`) e `3`× `100551` (nível `10`).
     - **`100563` (nível `8`, exclusão não nativa):** `3`× na limpeza controlada das tarefas locais após expiração da janela de `60 s` (`14:55:02`–`.04`), com **`0`× `100564`** (comprovando o funcionamento correto de `timeframe="60"`).

---

## 2. Pré-voo e desenho dos testes

Antes da Rodada 1, o pré-voo verificou relógio, rede, políticas de auditoria, configuração do agente e ruleset nativo:
- **Sincronização de relógio e rede:** `SIEM01` (`14:04:12 -03`), `WIN11-CLI01` (`14:04:55`, `Ethernet0 = 10.10.10.100`) e `KALI01` (`14:14:52 -03`, `eth0 = 10.10.10.66`, `/usr/bin/impacket-atexec` disponível).
- **Auditoria baseline (`auditpol` na `WIN11-CLI01`):** subcategoria `{0CCE9227-69AE-11D9-BED3-505054503030}` (*Outros Eventos de Acesso a Objetos*) em **`Sem Auditoria`**.
- **Canal `Microsoft-Windows-TaskScheduler/Operational`:** `IsEnabled = True` com `15.786` registros no endpoint, mas **não listado** em `C:\Program Files (x86)\ossec-agent\ossec.conf`.
- **Auditoria do ruleset nativo no `SIEM01` (`Wazuh 4.14.10`):**
  - `0580-win-security_rules.xml`: apenas `60228` (nível `4`, `T1053`, `Event ID 4698`); sem regras para `4699` ou `4702`.
  - `0955-WEF-baseline_rules.xml`: `67014` (`106`), `67015` (`141`) e `67016` (`142`), todas nível `3`, `T1053.005`, herdando de `60009`.
  - `grep -rniE "schtasks|scheduled.task"`: nenhuma regra para `schtasks.exe` em `0595-win-sysmon_rules.xml` ou no restante do ruleset.

### Escopo controlado das rodadas

| Rodada | Horário (UTC-3) | Estado do ambiente (GPO / Coleta / SIEM) | Etapas executadas | Objetivo |
|---|---|---|---|---|
| **Rodada 1 (Baseline)** | `14:20:37`–`14:24:42` | `Other Object Access Events` desligado; `TaskScheduler/Operational` fora do `ossec.conf`; regras nativas | **1A:** `schtasks /create` + `/run` (`SOCLab-Task-CLI`) · **1B:** PowerShell `Register-ScheduledTask` (`SOCLab-Task-PS`) · **1C:** `impacket-atexec` remoto (`\UaVjzpjC`, `whoami`) | Medir pontos cegos reais do SIEM nas 3 superfícies |
| **Calibração pós-coleta** | `14:37:43`–`14:39:49` | `Audit Other Object Access Events` ativo na GPO + XPath `TaskScheduler/Operational` no agente (`WIN11-CLI01` e `DC01`) | Limpeza da Rodada 1 + criação/exclusão de `SOCLab-Calib` | Inspecionar nomes exatos de campos JSON (`4698`, `106`, `141`) antes de escrever as regras |
| **Rodada 2 (Validação)** | `14:50:52`–`14:55:04` | GPO + XPath + [`t1053_scheduled_task_rules.xml`](../detections/wazuh/t1053_scheduled_task_rules.xml) (`100560`–`100564`) | **2A-1:** `SOCLab-Task-Benign` (`whoami.exe`) · **2A-2:** `SOCLab-Task-CLI` (`cmd.exe` + `C:\Temp`) · **2B:** `SOCLab-Task-PS` (`powershell.exe` + `C:\Temp`) · **2C:** `impacket-atexec` (`\AEjONKVI`, `whoami`) · **Limpeza pós-60 s** | Validar ao vivo as 5 regras (`100560`–`100564`), latência, expiração de janela e `0` FPs |

### Comandos defensivos de verificação utilizados

```powershell
# WIN11-CLI01 — pré-voo de auditoria (GUID universal), canal TaskScheduler e ossec.conf
auditpol /get /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}"
Get-WinEvent -ListLog "Microsoft-Windows-TaskScheduler/Operational" | Select-Object LogName, IsEnabled, RecordCount
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.conf" -Pattern "TaskScheduler|Sysmon|Security"

# WIN11-CLI01 — inspeção local dos eventos 106/141 e Sysmon 1 (Rodada 1) e 4698/4699 (calibração)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106,141; StartTime=(Get-Date).AddMinutes(-20)} |
  Select-Object TimeCreated, Id, Message | Format-Table -Wrap
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddMinutes(-20)} |
  Where-Object { $_.Message -match "schtasks" } | Select-Object TimeCreated, Id, Message | Format-List
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698,4699; StartTime=(Get-Date).AddMinutes(-15)} |
  Select-Object TimeCreated, Id, Message | Format-List
```

```bash
# SIEM01 — auditoria do ruleset nativo, resumo de alertas e medição de latência ponta a ponta
grep -rniE "schtasks|scheduled.task" /var/ossec/ruleset/rules/ | head -n 40

grep -E "2026-12-10T14:(49|5[0-9])|2026-12-10T15:" /var/ossec/logs/alerts/alerts.json | \
  jq -r 'select(.rule.id | test("^1005(5|6)")) | [.timestamp[11:23], .agent.name, .rule.id, .rule.level, (.rule.mitre.id // [] | join(",")), .rule.description] | @tsv'

grep -E "2026-12-10T14:(49|5[0-9])|2026-12-10T15:" /var/ossec/logs/alerts/alerts.json | \
  jq -r 'select(.rule.id | test("^10056")) | {alert_time:.timestamp, win_time:.data.win.system.systemTime, rule:.rule.id, lvl:.rule.level, task:.data.win.eventdata.taskName, locality:.data.win.eventdata.rpcCallClientLocality, user:(.data.win.eventdata.subjectUserName // .data.win.eventdata.user)}'
```

---

## 3. Linha do tempo (`2026-12-10`, UTC-3)

### Rodada 1 — Baseline nativo

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:20:37`–`14:20:56` | **Teste 1A:** criação (`schtasks /create`) e execução (`schtasks /run`) de `\SOCLab-Task-CLI` gravando `cli-ok` em `C:\Temp\soclab_task_cli.txt`. Localmente: `TaskScheduler 106` e `Sysmon 1` (`PID 7076` e `4056`). No SIEM: **`0` alertas** | `WIN11-CLI01` / `SIEM01` |
| `14:21:16`–`14:21:18` | **Teste 1B:** criação (`Register-ScheduledTask`) e execução (`Start-ScheduledTask`) de `\SOCLab-Task-PS` gravando timestamp via `powershell.exe`. Localmente: `TaskScheduler 106` às `14:21:17`. No SIEM: **`0` alertas** | `WIN11-CLI01` / `SIEM01` |
| `14:24:28`–`14:24:38` | **Teste 1C:** `impacket-atexec` do `KALI01` (`10.10.10.66`) autentica como `SOCLAB\bruno.costa`, cria, executa (`whoami` → `autoridade nt\sistema`) e deleta `\UaVjzpjC` no mesmo segundo (`14:24:38`, `TaskScheduler 106` + `141` locais) | `KALI01` / `WIN11-CLI01` |
| `14:24:39`–`14:24:42` | No SIEM: `WEB01` Suricata `3`× `86601` (`ET INFO NTLM`, `.082`–`.090`); `WIN11-CLI01` dispara regras do Cenário 04 (`100550` nível `8` + `3`× `100551` nível `10` em `ADMIN$`) e Sysmon nativo (`92052` nível `4`, `svchost.exe → cmd.exe /C whoami > C:\WINDOWS\Temp\UaVjzpjC.tmp 2>&1`; `92032` nível `3`, `cmd.exe → whoami.exe`). **`0` alertas `T1053.005`** | `WEB01` / `WIN11-CLI01` / `SIEM01` |

### Remediação e calibração

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:37:43` / `14:39:49` | `Audit Other Object Access Events` habilitado em *Advanced Audit Policy* na `GPO-SOC-Auditoria-Avancada` (`Êxito e Falha` / `Success and Failure`) e coleta filtrada `TaskScheduler/Operational` (`106,140,141,142`) iniciada sem erro nos agentes `WIN11-CLI01` e `DC01` | `DC01` / `WIN11-CLI01` |
| `14:38:15`–`14:38:19` | Limpeza das tarefas da Rodada 1 e micro-teste `SOCLab-Calib`: entregues `60228` (`4698`, nível `4`), `67014` (`106`, nível `3`, `"Task Scheduler: ."`) e `67015` (`141`, nível `3`, `"Task Scheduler: ."`); `4699` gravado localmente (`3`×), mas silenciado no Wazuh (`0` alertas) | `WIN11-CLI01` / `SIEM01` |
| `14:47:45`–`14:48:03` | `t1053_scheduled_task_rules.xml` (`100560`–`100564`) validado no `wazuh-analysisd -t` (sem erros) e `wazuh-manager` reiniciado (`active (running)`) | `SIEM01` |

### Rodada 2 — Validação ao vivo e limpeza pós-60 s

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:50:53.676`–`.687` | **Teste 2A-1 (`\SOCLab-Task-Benign`, `schtasks` + `whoami.exe`):** **`100560` (nível `8`, latência `1.002 ms`)** + **`100562` (nível `8`, Sysmon, latência `1.075 ms`)** | `WIN11-CLI01` / `SIEM01` |
| `14:51:01.796`–`.956` | **Teste 2A-2 (`\SOCLab-Task-CLI`, `schtasks` + `cmd.exe` + `C:\Temp`):** promovida para **`100561` (nível `10`, latência `1.007 ms`)** + **`100562` (nível `8`, Sysmon, latência `1.206 ms`)** | `WIN11-CLI01` / `SIEM01` |
| `14:51:12.296` | **Teste 2B (`\SOCLab-Task-PS`, PowerShell `Register-ScheduledTask` + `powershell.exe` + `C:\Temp`):** **`100561` (nível `10`, latência `1.090 ms`)** e `0`× `100562` | `WIN11-CLI01` / `SIEM01` |
| `14:51:34`–`14:51:43.941` | **Teste 2C (`impacket-atexec` `\AEjONKVI`, `whoami` → `autoridade nt\sistema`):** cadeia completa no SIEM — `100550` (nível `8`, `.847`) → **`100561` (nível `10`, `.857`, latência `1.056 ms`, `4698`)** → **`100564` (nível `12`, `.905`, latência `1.075 ms`, criação → exclusão em `28,7 ms` no Windows)** → `3`× `100551` (nível `10`, `ADMIN$`, `.922`/`.936`/`.941`) + `3`× `86601` Suricata NTLM na `WEB01` (`14:51:41.614`–`.620`) | `KALI01` / `WIN11-CLI01` / `WEB01` / `SIEM01` |
| `14:55:02.998`–`14:55:04.225` | **Limpeza pós-60 s:** exclusão das 3 tarefas locais (`SOCLab-Task-Benign`, `SOCLab-Task-CLI`, `SOCLab-Task-PS`) dispara exatamente **`3`× `100563` (nível `8`)** e **`0`× `100564`**, provando a 5ª regra e a expiração correta de `timeframe="60"` | `WIN11-CLI01` / `SIEM01` |

---

## 4. Detecção

### Comparativo antes e depois da auditoria + coleta + análise heurística

| Vetor / Etapa | Rodada 1 (Baseline nativo) | Rodada 2 (Pós-GPO, XPath e `100560`–`100564`) | Latência ponta a ponta | Evolução observada |
|---|---|---|---|---|
| **Criação local via `schtasks.exe` simples (2A-1)** | *Não testada separadamente* (coberta pelo ponto cego de 1A) | **`100560` (nível `8`, `4698`)** + **`100562` (nível `8`, Sysmon `1`)** | `1.002–1.075 ms` | Visibilidade dupla (Security + Sysmon) fora de `\Microsoft\Windows\` |
| **Criação local via `schtasks.exe` suspeita (1A / 2A-2)** | **`0` alertas** (ponto cego total) | **`100561` (nível `10`, `4698`)** + **`100562` (nível `8`, Sysmon `1`)** | `1.007–1.206 ms` | Promoção automática de `100560` → `100561` (sem alerta duplicado) ao detectar `cmd.exe` / `\Temp\` |
| **Criação local via PowerShell `Register-ScheduledTask` (1B / 2B)** | **`0` alertas** (ponto cego total) | **`100561` (nível `10`, `4698`)** (`0`× `100562`) | `1.090 ms` | Detecção agnóstica de processo via `4698` (`TaskContent`), imune à evasão de `schtasks.exe` |
| **Execução remota efêmera `impacket-atexec` (1C / 2C)** | `0` alertas `T1053.005` (apenas `100550`/`100551` do Cenário 04 + Sysmon `92052` lvl `4` / `92032` lvl `3`) | **`100561` (nível `10`)** + **`100564` (nível `12`, efêmera em `28,7 ms`)** + `100550`/`100551` + Suricata `86601` | `1.056–1.075 ms` | Cadeia completa de defesa em profundidade culminando em alerta crítico nível `12` (`T1053.005`, `T1021`, `T1070`) |
| **Exclusão de tarefa não nativa após `> 60 s`** | **`0` alertas** (`4699` sem auditoria e sem regra nativa) | **`3`× `100563` (nível `8`, `4699`)** e **`0`× `100564`** | `~1 s` | Fecha lacuna de `4699` e comprova `0` falsos positivos na correlação temporal de `60 s` |

### Regras de análise heurística criadas ([`t1053_scheduled_task_rules.xml`](../detections/wazuh/t1053_scheduled_task_rules.xml))

1. **`100560` (nível `8`, `T1053`, `T1053.005`):** herda de `60228` (`Event ID 4698`), exclui tarefas nativas da árvore Microsoft (`(?i)^\\+Microsoft\\+(Windows|Edge|Office)\\+`, evitando ruído em tarefas legítimas como `SilentCleanup`) e enriquece a descrição com autor (`subjectDomainName\subjectUserName`) e `taskName`. Marca o grupo interno `t1053_task_created`.
2. **`100561` (nível `10`, `T1053`, `T1053.005`, `T1059`):** especializa `100560` quando `win.eventdata.taskContent` invoca interpretadores/LOLBins (`cmd.exe`, `cmd /`, `powershell`, `pwsh`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `certutil`) ou caminhos anômalos (`\Temp\`, `\Users\Public\`, `\AppData\`, `ADMIN$`). Também integra o grupo `t1053_task_created`.
3. **`100562` (nível `8`, `T1053`, `T1053.005`):** herda de `<if_group>sysmon_event1</if_group>`, detectando `schtasks.exe` com parâmetros `/create` ou `/change` (`-create`/`-change`), sem disparar em consultas administrativas (`/query`).
4. **`100563` (nível `8`, `T1053`, `T1053.005`, `T1070`):** herda de `60103`, captura `Event ID 4699` (exclusão de tarefa agendada fora da árvore nativa da Microsoft), fechando a lacuna onde `4699` caía silenciosamente em nível `0`.
5. **`100564` (nível `12`, `T1053`, `T1053.005`, `T1021`, `T1070`, `timeframe="60"`):** correlação heurística sobre `100563` combinada a `<if_matched_group>t1053_task_created</if_matched_group>` e `<same_field>win.eventdata.taskName</same_field>`, disparando quando a **mesma tarefa** é criada (`4698`) e excluída (`4699`) em menos de `60` segundos — padrão comportamental clássico de execução remota efêmera (`impacket-atexec`).

---

## 5. Análise

### 5.1 Por que detectar pelo `Event ID 4698` em vez de depender só de `schtasks.exe`
Na Rodada 2, o contraste entre os Testes **2A-2** (`schtasks.exe`) e **2B** (`Register-ScheduledTask`) ficou explícito com evidência: enquanto a `100562` (Sysmon `1`) disparou somente para `schtasks.exe`, o **Event ID `4698`** capturou **todas as três superfícies** (`schtasks.exe`, PowerShell/CIM e RPC remoto `\pipe\atsvc`) trazendo ainda o XML completo da tarefa em `win.eventdata.taskContent` (comando, argumentos, contexto de usuário e gatilho). A regra `100562` complementa o `4698` como camada de defesa em profundidade caso a auditoria *Security* seja adulterada.

### 5.2 Filtro XPath na coleta do `TaskScheduler/Operational` e bug nativo de `67014`/`67015`
No pré-voo, `Microsoft-Windows-TaskScheduler/Operational` já continha **`15.786` eventos** — majoritariamente eventos rotineiros de disparo e conclusão de tarefas nativas (`100`, `102`, `107`, `200`, `201`). Aplicar `<query>Event/System[EventID=106 or EventID=140 or EventID=141 or EventID=142]</query>` em [`agent-localfile-taskscheduler.xml`](../configs/wazuh/agent-localfile-taskscheduler.xml) reduziu drasticamente o ruído na origem. Durante a calibração, comprovou-se ainda que as regras nativas `67014` (`106`) e `67015` (`141`) em `0955-WEF-baseline_rules.xml` exibem a descrição vazia **`"Task Scheduler: ."`** porque interpolam `$(win.eventdata.message)`, quando o texto real fica em `win.system.message` e os campos estruturados são `taskName` + `userContext` (`106`) e `taskName` + `userName` (`141`).

### 5.3 Achado empírico: `rpcCallClientLocality = "0"` mesmo em execução remota (`atexec`)
Uma hipótese comum na literatura é filtrar tarefas criadas remotamente verificando `rpcCallClientLocality != 0` no `Event ID 4698`. A inspeção do JSON real na Rodada 2 provou o contrário: no Teste 2C (`\AEjONKVI`, criado remotamente a partir do `KALI01` `10.10.10.66`), tanto o `4698` quanto o `4699` chegaram com **`"rpcCallClientLocality": "0"`**, porque a chamada RPC trafega sobre o named pipe SMB `\pipe\atsvc` e é despachada localmente no host pelo serviço de agendamento. Em vez de depender desse campo, a correlação comportamental **`100564`** (criação + exclusão da mesma tarefa em `< 60 s`) identificou a execução efêmera com precisão (`28,7 ms` entre criação e remoção no Windows) e `0` falsos positivos nas exclusões posteriores (`> 60 s`).

### 5.4 Defesa em profundidade com o Cenário 04 e o sensor Suricata
No Teste 2C (`impacket-atexec`), o ataque foi visível simultaneamente em **três camadas independentes**:
1. **Rede (`WEB01` Suricata):** `3`× `86601` (`ET INFO NTLM Session Setup`) às `14:51:41.614`–`.620`.
2. **Autenticação e SMB (regras do Cenário 04):** `100550` (nível `8`, logon NTLM `SOCLAB\bruno.costa` de `10.10.10.66`) e `3`× `100551` (nível `10`, acesso a `\\*\ADMIN$` para leitura de `ADMIN$\Temp\AEjONKVI.tmp`).
3. **Agendador de Tarefas (regras do Cenário 05):** `100561` (nível `10`, `4698` com `cmd.exe` + `\Temp\`) e `100564` (nível `12`, tarefa efêmera criada e excluída em `< 60 s`), mais Sysmon `92052`/`92032` na execução do payload.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto observado |
|---|---|---|
| IP de origem (remoto) | `10.10.10.66` | Origem (`KALI01`) das execuções remotas via RPC `\pipe\atsvc` sobre SMB (`445/tcp`) contra `WIN11-CLI01` (`10.10.10.100`) |
| Contas utilizadas | `SOCLAB\Administrator` (local) · `SOCLAB\bruno.costa` (remoto) | Criação local simulando persistência pós-exploração e execução remota como `NT AUTHORITY\SYSTEM` via conta com privilégio de Admin local |
| Tarefas locais de teste | `\SOCLab-Task-CLI` · `\SOCLab-Task-PS` · `\SOCLab-Task-Benign` | Tarefas criadas na raiz `\` fora da árvore `\Microsoft\Windows\` (todas removidas na limpeza final) |
| Tarefas efêmeras remotas (`atexec`) | `\UaVjzpjC` (Rodada 1) · `\AEjONKVI` (Rodada 2) | Nomes aleatórios de 8 caracteres criados na raiz `\`, executados como `SYSTEM` e excluídos em `< 1 s` (`28,7 ms` na Rodada 2) |
| Padrão de comando remoto (`Sysmon 1` / `4698`) | `svchost.exe → cmd.exe /C <cmd> > C:\WINDOWS\Temp\<8chars>.tmp 2>&1` | Execução remota via Agendador de Tarefas com coleta de saída pelo compartilhamento `ADMIN$\Temp\<8chars>.tmp` |

*(Nenhuma senha ou credencial foi registrada em linha de comando, documentação ou evidências — todas as autenticações do `KALI01` foram digitadas de forma interativa sem eco na tela.)*

---

## 7. Resposta e recomendações

- **Contenção imediata (em ambiente real):**
  - Isolar a estação `WIN11-CLI01` (`10.10.10.100`) e o host de origem (`10.10.10.66`), uma vez que houve execução de código como `NT AUTHORITY\SYSTEM`.
  - Redefinir a credencial de `SOCLAB\bruno.costa`, revogar sessões ativas e auditar todas as tarefas agendadas fora de `\Microsoft\Windows\` (`Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' }`) além de arquivos residuais em `C:\Windows\Temp\*.tmp` e `C:\Temp\`.
  - Correlacionar `4698`/`4699` com `4624` (`LogonType 3`) e `5140` (`ADMIN$`) em toda a rede para descartar persistência ou execução lateral em outros hosts.
- **Hardening recomendado:**
  - **Restringir administração local e SMB lateral:** remover privilégio permanente de Administrador local de contas cotidianas (adotar *tiering* e **Windows LAPS**) e restringir `445/tcp` entre estações no Firewall do Windows.
  - **Manter auditoria avançada completa via GPO:** preservar `Audit Other Object Access Events`, `Audit Logon` e `Audit File Share` juntos dentro de *Advanced Audit Policy Configuration* na `GPO-SOC-Auditoria-Avancada`.
  - **Monitorar ciclo de vida de tarefas no SIEM:** manter a coleta filtrada XPath (`106`, `140`, `141`, `142`) junto com `4698`/`4699` e Sysmon `1`, e revisar periodicamente na Fase 4 exceções legítimas de software corporativo que criem tarefas fora de `\Microsoft\Windows\`.
- **Artefatos de detecção entregues:**
  - [`configs/wazuh/agent-localfile-taskscheduler.xml`](../configs/wazuh/agent-localfile-taskscheduler.xml) (coleta XPath filtrada de `Microsoft-Windows-TaskScheduler/Operational`)
  - [`detections/wazuh/t1053_scheduled_task_rules.xml`](../detections/wazuh/t1053_scheduled_task_rules.xml) (regras heurísticas `100560`–`100564`)
  - Guia atualizado em [`detections/wazuh/README.md`](../detections/wazuh/README.md)

---

## 8. Evidências

![Pré-voo na WIN11-CLI01 mostrando Other Object Access Events sem auditoria e ossec.conf sem TaskScheduler](../evidence/t1053/fase3-win11-preflight-auditoria-ossec.png)
*Evidência 1 (Pré-voo — `WIN11-CLI01`): comprovação da dupla lacuna antes da Rodada 1 — `Outros Eventos de Acesso a Objetos` em `Sem Auditoria` e `Microsoft-Windows-TaskScheduler/Operational` ativo (`15.786` eventos) mas ausente no `ossec.conf`.*

![Pré-voo no SIEM01 auditando regras nativas do Wazuh para 4698 e TaskScheduler](../evidence/t1053/fase3-siem01-preflight-regras-nativas.png)
*Evidência 2 (Pré-voo — `SIEM01`): auditoria do ruleset nativo identificando apenas `0580-win-security_rules.xml` (`4698`) e `0955-WEF-baseline_rules.xml` (`TaskScheduler`), sem regras para `schtasks.exe`.*

![Rodada 1 na WIN11-CLI01 com criação e execução local via schtasks e PowerShell Register-ScheduledTask](../evidence/t1053/fase3-win11-rodada1-schtasks-powershell.png)
*Evidência 3 (Rodada 1 — `WIN11-CLI01`): execução com êxito dos Testes 1A (`SOCLab-Task-CLI`, `cli-ok`) e 1B (`SOCLab-Task-PS`, `14:21:18`), ambos invisíveis (`0` alertas) no SIEM.*

![Rodada 1 no KALI01 executando tarefa remota efêmera UaVjzpjC via impacket-atexec](../evidence/t1053/fase3-kali01-rodada1-atexec-remoto.png)
*Evidência 4 (Rodada 1 — `KALI01`): Teste 1C criando, executando como `autoridade nt\sistema` e excluindo a tarefa efêmera `\UaVjzpjC` na `WIN11-CLI01` (senha digitada interativamente, sem exposição).*

![Logs locais na WIN11-CLI01 comprovando eventos 106 e 141 no TaskScheduler e Sysmon 1 na Rodada 1](../evidence/t1053/fase3-win11-rodada1-taskscheduler-sysmon-local-1.png)
*Evidência 5 (Rodada 1 — `WIN11-CLI01` local): prova forense de que o Windows gravou `106` para as 3 tarefas e `106` + `141` no mesmo segundo (`14:24:38`) para `\UaVjzpjC`, além de Sysmon `Event ID 1` para `schtasks.exe`.*

![Inspeção forense no SIEM01 dos alertas nativos Sysmon 92052 e 92032 na Rodada 1](../evidence/t1053/fase3-siem01-rodada1-sysmon-92052-92032.png)
*Evidência 6 (Rodada 1 — `SIEM01`): detalhamento dos alertas nativos de nível baixo (`92052` nível `4`: `svchost.exe → cmd.exe /C whoami > C:\WINDOWS\Temp\UaVjzpjC.tmp 2>&1` e `92032` nível `3`: `whoami.exe`), sem nenhum alerta `T1053.005`.*

![Configuração de coleta filtrada XPath no ossec.conf e auditpol atualizado na WIN11-CLI01](../evidence/t1053/fase3-win11-ossec-localfile-taskscheduler.png)
*Evidência 7 (Remediação — `WIN11-CLI01`): adição do bloco `<localfile>` com filtro XPath (`106,140,141,142`) em `ossec.conf` e confirmação de `Outros Eventos de Acesso a Objetos: Êxito e Falha` via GPO.*

![Validação da coleta TaskScheduler no agente da WIN11-CLI01 após gpupdate e restart](../evidence/t1053/fase3-win11-gpupdate-wazuh-restart.png)
*Evidência 8 (Remediação — `WIN11-CLI01`): `gpupdate /force`, reinício do `WazuhSvc` e confirmação `INFO: (1951): Analyzing event log: 'Microsoft-Windows-TaskScheduler/Operational'` sem erros (replicada igualmente no `DC01`).*

![Instalação de t1053_scheduled_task_rules.xml no SIEM01 com wazuh-analysisd -t limpo](../evidence/t1053/fase3-siem01-install-regras-100560-analysisd.png)
*Evidência 9 (Remediação — `SIEM01`): instalação de `t1053_scheduled_task_rules.xml`, aprovação sem erros no `wazuh-analysisd -t` e reinício limpo do `wazuh-manager` (`active (running)` às `14:48:03`).*

![Rodada 2 na WIN11-CLI01 executando Testes 2A-1, 2A-2 e 2B](../evidence/t1053/fase3-win11-rodada2-schtasks-powershell.png)
*Evidência 10 (Rodada 2 — `WIN11-CLI01`): execução controlada dos Testes 2A-1 (`SOCLab-Task-Benign`), 2A-2 (`SOCLab-Task-CLI`) e 2B (`SOCLab-Task-PS`).*

![Rodada 2 no KALI01 executando Teste 2C com tarefa efêmera AEjONKVI](../evidence/t1053/fase3-kali01-rodada2-atexec-remoto.png)
*Evidência 11 (Rodada 2 — `KALI01`): Teste 2C às `14:51:34` criando, executando como `autoridade nt\sistema` e excluindo a tarefa efêmera `\AEjONKVI`.*

![Validação ao vivo na Rodada 2 no SIEM01 com disparos de 100560, 100561, 100562, 100564 e regras 100550/100551](../evidence/t1053/fase3-siem01-rodada2-alertas-100560-100564.png)
*Evidência 12 (Rodada 2 — `SIEM01` CLI): visão unificada dos alertas de análise heurística (`100560` nível `8`, `100561` nível `10`, `100562` nível `8`, `100564` nível `12` e defesa em profundidade com `100550`/`100551`) e `0` falsos positivos.*

![Medição de latência na Rodada 2 para os testes locais 2A-1, 2A-2 e 2B](../evidence/t1053/fase3-siem01-rodada2-latencia-parte1.png)
*Evidência 13 (Rodada 2 — `SIEM01`): comparação `alert_time` vs. `win_time` confirmando latências de `1.002–1.206 ms` nos testes locais `2A-1`, `2A-2` e `2B`.*

![Medição de latência e comprovação de rpcCallClientLocality zero no atexec remoto AEjONKVI](../evidence/t1053/fase3-siem01-rodada2-latencia-parte2-atexec.png)
*Evidência 14 (Rodada 2 — `SIEM01`): detalhe do Teste 2C (`\AEjONKVI`) mostrando `100561` (`1.056 ms`) e `100564` nível `12` (`1.075 ms`), diferença de `28,7 ms` entre criação e exclusão no Windows e comprovação empírica de `locality = "0"` mesmo na criação remota.*

![Wazuh Dashboard da WEB01 na Rodada 2 confirmando 3 alertas Suricata NTLM no Teste 2C](../evidence/t1053/fase3-web01-rodada2-dashboard-suricata-ntlm.png)
*Evidência 15 (Rodada 2 — `SIEM01` Dashboard, agente `WEB01`): telemetria de rede complementar com `3` alertas `86601` (`ET INFO NTLM`) às `14:51:41.614`–`.620` durante o Teste 2C.*

![Validação da regra 100563 nível 8 na limpeza pós-60s sem disparo da 100564](../evidence/t1053/fase3-siem01-rodada2-validacao-100563-pos60s.png)
*Evidência 16 (Rodada 2 — `SIEM01`, limpeza pós-60 s): remoção das 3 tarefas locais disparando exatamente `3`× `100563` (nível `8`) e `0`× `100564`, comprovando a expiração correta da janela `timeframe="60"`.*

*(As demais capturas de apoio — pré-voo do `KALI01`, Sysmon `/create` completo da Rodada 1, calibração `SOCLab-Calib`, validação no `DC01`, limpeza local na `WIN11-CLI01` e Dashboard Suricata da Rodada 1 — também estão arquivadas em [`evidence/t1053/`](../evidence/t1053/).)*

---

## 9. Lições aprendidas

- **Não confiar apenas em regras de criação de processo (`schtasks.exe`):** o Teste 2B provou na prática que `Register-ScheduledTask` (API CIM/COM via PowerShell) não invoca `schtasks.exe`; a detecção robusta exige **`Event ID 4698`** (que traz o XML `TaskContent` completo independentemente da ferramenta de criação), usando Sysmon `1` (`100562`) como camada complementar.
- **Sempre inspecionar o evento real no `alerts.json` antes de escrever regras:** a micro-calibração revelou três detalhes que quebrariam regras escritas "no escuro": o bug `"Task Scheduler: ."` nas regras nativas `67014`/`67015` (`$(win.eventdata.message)` inexistente), o silenciamento total de `4699` em `60103` (`level="0"`) e o XML escapado (`&lt;Command&gt;`) em `taskContent`.
- **Não presumir semântica de `rpcCallClientLocality` sem testar ao vivo:** mesmo em uma execução remota vinda do `KALI01` (`impacket-atexec` via `\pipe\atsvc` sobre SMB), o Windows registrou `rpcCallClientLocality = "0"`. A **análise heurística** comportamental de ciclo efêmero (`100564`: criação + exclusão da mesma tarefa em `< 60 s`) superou essa limitação e escalou para nível `12` com `0` falsos positivos.
- **Filtrar canais ruidosos na origem (XPath):** aplicar `<query>` no `<localfile>` de `Microsoft-Windows-TaskScheduler/Operational` garantiu telemetria dos eventos de ciclo de vida (`106`, `140`, `141`, `142`) sem despejar milhares de eventos rotineiros no SIEM.
