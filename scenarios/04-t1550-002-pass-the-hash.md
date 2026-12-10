# Cenário 04: Pass-the-Hash e movimentação lateral via SMB/Admin$ (`T1550.002` / `T1021.002`)

| Campo | Valor |
|---|---|
| Data das execuções | `2026-12-09` (Rodada 1 — Baseline nativo; Rodada 2 — Primeira validação pós-GPO/regras) e `2026-12-10` (Rodada 2b — Validação final após correção de GPO e regex) |
| Técnicas (MITRE ATT&CK) | `T1550.002`: Pass the Hash (Lateral Movement) · `T1021.002`: SMB/Windows Admin Shares (Lateral Movement) · `T1569.002`: Service Execution (Execution) · `T1078.002`: Domain Accounts |
| Origem | `KALI01` (`10.10.10.66`, autenticando via hash NT da conta de domínio `SOCLAB\bruno.costa`) |
| Alvos | `WIN11-CLI01` (`10.10.10.100`, onde `bruno.costa` possui privilégio de Administrador local) e `DC01` (`10.10.10.10`, onde `bruno.costa` é usuário comum — teste comparativo de menor privilégio) |
| Método de detecção | Windows Security `4624` (LogonType 3, `NtLmSsp`), `4672`, `5140` (`Audit File Share`), Windows System `7045` + Sysmon (`1`, `11`) + **análise heurística** customizada no Wazuh (`100550`–`100553`, níveis `8` a `12`) + correlação com Suricata `8.0.3` (`WEB01`) |
| Severidade avaliada | **Crítica** (autenticação remota NTLM sem senha em texto claro, acesso `READ,WRITE` a `ADMIN$`/`C$` e execução remota de comandos como `NT AUTHORITY\SYSTEM` via criação de serviço) |
| Status do cenário | **Concluído** (Rodadas 1, 2 e 2b executadas; regras `100550`, `100551`, `100552` e `100553` validadas ao vivo) |

---

## 1. Resumo

Foi simulada uma cadeia completa de movimentação lateral em cenário *assumed breach*: o adversário no `KALI01` (`10.10.10.66`) utiliza o hash NT da conta de domínio **`bruno.costa`** (`GG-TI`, configurado como Administrador local apenas na estação `WIN11-CLI01`, sem privilégio administrativo no `DC01`) para executar três etapas consecutivas — **(A)** autenticação SMB por Pass-the-Hash e enumeração de compartilhamentos em `WIN11-CLI01` e `DC01`, **(B)** acesso interativo a `ADMIN$` na `WIN11-CLI01` e **(C)** execução remota de comandos como `NT AUTHORITY\SYSTEM` via criação de serviço SMB.

O experimento percorreu três rodadas documentadas com evidência, expondo lacunas reais de auditoria Windows, limitações do ruleset padrão do Wazuh `4.14.10` e refinamentos necessários via **análise heurística**:

1. **Rodada 1 — Baseline nativo (`2026-12-09`, `14:10:51`–`14:16:40`):**
   - **Subnotificação severa da intrusão completa:** mesmo com execução remota de comandos como `NT AUTHORITY\SYSTEM` na `WIN11-CLI01` (5 execuções de serviço `vJJAXOvW` com `%COMSPEC%` + `C$\__output_...` + `.bat` em `%SYSTEMROOT%`), **nenhum alerta no SIEM ultrapassou o nível `6`** (`92652` nível `6`, `92217` nível `6`, `61138` nível `5`, `92052` nível `4`).
   - **Lacuna total em compartilhamentos administrativos (`ADMIN$` / `C$`):** comprovado localmente via `Get-WinEvent` na `WIN11-CLI01` — **`Event ID 5140 = 0`** e **`5145 = 0`**, porque `Audit File Share` estava desabilitado na `GPO-SOC-Auditoria-Avancada`. O acesso interativo a `ADMIN$` na Etapa 1B não deixou registro de qual share foi aberto.
   - **Limitações da regra nativa `92652` (`4624` NTLM):** dispara no mesmo nível (`6`) tanto para `bruno.costa` quanto para sessões anônimas (`LOGON ANÔNIMO` / `ANONYMOUS LOGON`), além de exibir domínio vazio (`User:\bruno.costa`) por referenciar `subjectDomainName` em vez de `targetDomainName`.
   - **Achados técnicos relevantes em campo:** observou-se `keyLength = 128` com `lmPackageName = NTLM V2` (desmistificando a ideia de que Pass-the-Hash moderno sempre produz `keyLength = 0`) e `elevatedToken = %%1842` em **ambos** os hosts (`WIN11-CLI01` e `DC01`), comprovando que esse campo não distingue sozinho sessões administrativas — papel cumprido por `Event ID 4672` (`3`× na `WIN11-CLI01`, `0`× no `DC01`) e pelo sucesso/falha em `5140`.
   - **Suricata (`WEB01`):** capturou `SMB2_COMMAND_SESSION_SETUP` e `dcerpc BIND` (`135/tcp`) para ambos os hosts, mas gerou `3` alertas `ET INFO NTLM` (`86601`, nível `3`) **apenas** na negociação contra o `DC01` (`10.10.10.10`), sem nenhum alerta IDS contra a `WIN11-CLI01`.
2. **Rodada 2 — Primeira validação e dois achados reais de engenharia (`2026-12-09`, `14:50:06`–`14:52:00`):**
   - Após habilitar `Audit File Share` na GPO e instalar [`t1550_pth_lateral_rules.xml`](../detections/wazuh/t1550_pth_lateral_rules.xml), **`100552` (nível `12`, `7045`)** disparou `3`× em **`466–491 ms`** e **`100551` (nível `10`, `5140`)** disparou `18`× em **`145–486 ms`**.
   - Entretanto, a validação ao vivo revelou dois problemas sutis: **(i)** o regex inicial `(?i)(ADMIN|C)\$$` na `100551` casou indevidamente `\\*\IPC$` (pois `IPC$` termina em `C$`); e **(ii)** ativar a primeira subcategoria em *Advanced Audit Policy Configuration* na GPO sobrescreveu a política legada e zerou `Audit Logon` (`4624 = 0` na Rodada 2 — inclusive reportado automaticamente pelo módulo SCA CIS Benchmark `19011` no `DC01`). Também se descobriu a regra nativa `67017` (`0955-WEF-baseline_rules.xml`, nível `3`) para `5140`.
3. **Rodada 2b — Validação final completa (`2026-12-10`, `09:58:47`–`10:01:02`):**
   - Após habilitar explicitamente `Audit Logon` (Success and Failure) dentro de *Advanced Audit Policy* na GPO e ajustar a `100551` para `<if_sid>60103, 67017</if_sid>` com `(?i)\\(ADMIN|C)\$$`, **todas as 4 regras de análise heurística dispararam ao vivo com `0` falsos positivos e `0` disparos em `IPC$`**:
     - **`100550` (nível `8`):** `3`× (`2`× `WIN11-CLI01`, `1`× `DC01`, latência `922–1.028 ms`), ignorando `LOGON ANÔNIMO`/`ANONYMOUS LOGON`.
     - **`100551` (nível `10`):** `15`× (`10`× `C$` + `5`× `ADMIN$`, `0`× `IPC$`), fechando a lacuna de compartilhamentos administrativos.
     - **`100552` (nível `12`):** `3`× (`cd`, `whoami`, `hostname` no serviço `SRJiQsHJ` como `LocalSystem`, latência `959–988 ms`).
     - **`100553` (nível `12`):** `1`× (`10:00:37.696`, latência `1.044 ms`), correlacionando os `3+` logons remotos NTLM de `SOCLAB\bruno.costa` vindos de `10.10.10.66` em menos de 3 minutos.

---

## 2. Pré-voo e desenho dos testes

Antes da Rodada 1, foram preparados e verificados os pré-requisitos em todas as VMs:
- **Sincronização de relógio:** todas as VMs confirmadas em `UTC-3` (`DC01`, `WIN11-CLI01`, `SIEM01`, `WEB01` e `KALI01`); agentes `001` (`WIN11-CLI01`), `002` (`DC01`) e `003` (`WEB01`) todos `Active` no `SIEM01`.
- **Princípio do menor privilégio no escopo:** `SOCLAB\bruno.costa` (`GG-TI`) foi adicionado via GUI (`lusrmgr.msc`) ao grupo local **`Administradores`** apenas na `WIN11-CLI01` (permanecendo usuário comum sem privilégio administrativo no `DC01`).
- **Conectividade SMB (TCP 445) na `WIN11-CLI01`:** `Get-NetFirewallRule -Name "FPS-SMB-In-TCP*"` revelou que `FPS-SMB-In-TCP-NoScope` (perfil `Domain`) estava `False`; habilitada exclusivamente a regra do perfil `Domain` (`Enable-NetFirewallRule -Name "FPS-SMB-In-TCP-NoScope"`).
- **Auditoria baseline verificada via `auditpol` (`DC01` e `WIN11-CLI01`):** `Logon` ativo (`Success and Failure` / `Êxito e Falha`), enquanto `File Share` (`5140`) e `Detailed File Share` (`5145`) estavam em **`No Auditing` / `Sem Auditoria`** — mantidos assim na Rodada 1 para comprovar a lacuna real antes da correção.
- **Auditoria do ruleset nativo no `SIEM01`:** identificadas `92651` (`level="0"`) e `92652` (nível `6`, `T1550.002`) em `0840-win_event_channel.xml`, `61138` (nível `5`, `7045`) em `0590-win-system_rules.xml`, `60103` (`level="0"`) em `0580-win-security_rules.xml` e, na Rodada 2, `67017` (nível `3`, `5140`) em `0955-WEF-baseline_rules.xml`.

### Escopo controlado das rodadas

| Rodada | Data e horário (UTC-3) | Estado do ambiente (GPO / SIEM) | Etapas executadas | Objetivo |
|---|---|---|---|---|
| **Rodada 1 (Baseline)** | `2026-12-09` `14:10:51`–`14:16:40` | Regras nativas Wazuh `4.14.10`; `Audit File Share` desligado (`5140 = 0`) | **1A:** PtH + shares (`WIN11-CLI01` e `DC01`) · **1B:** acesso `ADMIN$` (`ls`) · **1C:** execução remota via serviço SMB (`hostname`, `whoami`) | Medir telemetria nativa, severidade máxima e lacunas reais |
| **Rodada 2 (1ª pós-regras)** | `2026-12-09` `14:50:06`–`14:52:00` | `Audit File Share` ligado na GPO + `t1550_pth_lateral_rules.xml` (v1) | **2A**, **2B**, **2C** (mesma sequência) | Validar `100550`–`100553` ao vivo; revelou bug de `IPC$` e sobrescrita de `Audit Logon` na GPO |
| **Rodada 2b (Validação final)** | `2026-12-10` `09:58:47`–`10:01:02` | `Audit Logon` + `Audit File Share` em *Advanced Audit Policy* + `t1550_pth_lateral_rules.xml` (v2) | **2b-A**, **2b-B**, **2b-C** (sequência completa em ~2 min) | Validar disparo simultâneo das 4 regras (`100550`–`100553`), latência e `0` FPs |

### Comandos defensivos de verificação utilizados

```powershell
# WIN11-CLI01 — pré-voo: grupo Administradores, regra SMB Domain e políticas efetivas (GUIDs universais)
Get-LocalGroupMember -Group "Administradores"
Get-NetFirewallRule -Name "FPS-SMB-In-TCP*" | Select-Object Name, Enabled, Profile
auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}","{0CCE9224-69AE-11D9-BED3-505054503030}","{0CCE9244-69AE-11D9-BED3-505054503030}"

# WIN11-CLI01 — comprovação local da lacuna de 5140/5145 e inspeção dos serviços 7045 na Rodada 1
$ini = Get-Date "2026-12-09 14:10:40"
$fim = Get-Date "2026-12-09 14:17:00"
foreach ($id in 4624, 4672, 5140, 5145) {
  $qtd = (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$ini; EndTime=$fim} -ErrorAction SilentlyContinue | Measure-Object).Count
  "Security EventID $id : $qtd"
}
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=$ini; EndTime=$fim} |
  Select-Object TimeCreated, Id, Message | Format-List
```

```bash
# SIEM01 — resumo agrupado de alertas na janela e inspeção das regras heurísticas 100550-100553 com latência
sudo jq -r 'select(.timestamp >= "2026-12-09T14:10:40" and .timestamp <= "2026-12-09T14:17:00") | [.agent.name, .rule.id, (.rule.level|tostring), (.data.win.system.eventID // .data.event_type // "-"), .rule.description] | join(" | ")' /var/ossec/logs/alerts/alerts.json | sort | uniq -c | sort -rn

sudo jq -r 'select(.timestamp >= "2026-12-10T09:58:47") | select(.rule.id | test("^10055[0-3]$")) | [.timestamp, .data.win.system.systemTime // "-", .agent.name, .rule.id, (.rule.level|tostring), .rule.description] | @tsv' /var/ossec/logs/alerts/alerts.json

# WEB01 — telemetria de rede do Suricata na janela da Rodada 1 (excluindo DNS)
sudo jq -r 'select(.timestamp >= "2026-12-09T14:10:40" and .timestamp <= "2026-12-09T14:17:00") | select(.src_ip == "10.10.10.66" or .dest_ip == "10.10.10.66") | select(.event_type != "dns") | [.event_type, .src_ip, .dest_ip, (.dest_port|tostring), (.alert.signature // .smb.command // .dcerpc.request // "-"), (.smb.share // .smb.filename // "-")] | join(" | ")' /var/log/suricata/eve.json | sort | uniq -c | sort -rn
```

---

## 3. Linha do tempo (UTC-3)

### Rodada 1 — Baseline nativo (`2026-12-09`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:10:51` | Início da **Etapa 1A** no `KALI01` | `KALI01` |
| `14:11:04.519` | `WIN11-CLI01` registra `4624` (`92652`, nível `6`) para `LOGON ANÔNIMO` de `10.10.10.66` (sondagem inicial SMB) | `WIN11-CLI01` / `SIEM01` |
| `14:11:13.648`–`.651` | Pass-the-Hash bem-sucedido na `WIN11-CLI01` (`(Pwn3d!)`, `ADMIN$` e `C$` `READ,WRITE`): `4672` (`67028`, nível `3`) + `4624` (`92652`, nível `6`, `bruno.costa`, `LogonType 3`, `NtLmSsp`, `NTLM V2`, `keyLength=128`) | `WIN11-CLI01` / `SIEM01` |
| `14:11:40.906`–`14:11:41.004` | Tentativa contra `DC01`: `92652` (nível `6`, `ANONYMOUS LOGON`) no `DC01` e `3` alertas `86601` (nível `3`, `ET INFO NTLM...`) no Suricata da `WEB01` | `DC01` / `WEB01` / `SIEM01` |
| `14:11:50.818` | `DC01` registra `4624` (`92652`, nível `6`) para `bruno.costa` de `10.10.10.66`, mas **sem `4672`** e sem acesso a `ADMIN$`/`C$` (apenas `READ` em `IPC$`, `NETLOGON`, `SYSVOL`) | `DC01` / `SIEM01` |
| `14:12:25` | Fim da **Etapa 1A** | `KALI01` |
| `14:12:38`–`14:13:27` | **Etapa 1B:** acesso interativo a `ADMIN$` na `WIN11-CLI01` e listagem de `C:\Windows`. No SIEM apenas `67028` (`4672`) às `14:12:46.520` e `92652` (`4624`, nível `6`) às `.527` — **`0` eventos `5140`/`5145`** | `KALI01` / `WIN11-CLI01` / `SIEM01` |
| `14:13:36` | Início da **Etapa 1C** (execução remota via serviço SMB na `WIN11-CLI01`) | `KALI01` |
| `14:15:55.826`–`14:16:30.000` | Execução de 5 comandos como `NT AUTHORITY\SYSTEM` (`cd`, `hostnae`, `hostname`, `whoami`, `quit`): cada comando dispara `7045` (`61138`, nível `5`, serviço `vJJAXOvW`), `7009` (`61102`, nível `5`), Sysmon `1` (`92052`, nível `4`), Sysmon `11` (`92217`, nível `6`, `.bat` em `C:\Windows\`) e Sysmon `1` (`92032`, nível `3`). **Severidade máxima no SIEM: nível `6`** | `WIN11-CLI01` / `SIEM01` |
| `14:16:40` | Fim da **Etapa 1C** (encerramento da Rodada 1) | `KALI01` |

### Rodada 2 — Primeira validação pós-GPO/regras e diagnóstico (`2026-12-09`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:47` | `Audit File Share` habilitado em *Advanced Audit Policy* na `GPO-SOC-Auditoria-Avancada`; `t1550_pth_lateral_rules.xml` (v1) instalado no `SIEM01` | `DC01` / `WIN11-CLI01` / `SIEM01` |
| `14:50:06`–`14:52:00` | Execução das Etapas `2A`, `2B` e `2C`: **`100552` (nível `12`)** dispara `3`× (`HnOPpwBv`, latência `466–491 ms`) e **`100551` (nível `10`)** dispara `18`× (`10`× `C$`, `5`× `ADMIN$`, `3`× `IPC$`, latência `145–486 ms`), além de `6`× `60104` (`5140` `AUDIT_FAILURE`) no `DC01` | `WIN11-CLI01` / `DC01` / `SIEM01` |
| `14:58` | Diagnóstico imediato comprova os 2 ajustes necessários: `auditpol` mostra `Logon: Sem Auditoria` (`4624 = 0`, efeito de sobrescrita *Legacy* vs. *Advanced* na GPO) e regex `(ADMIN|C)\$$` casou `IPC$` | `WIN11-CLI01` / `SIEM01` |

### Rodada 2b — Validação final completa (`2026-12-10`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `09:52`–`09:54` | `Audit Logon` e `Audit File Share` confirmados ambos em `Success and Failure` / `Êxito e Falha` no `DC01` e `WIN11-CLI01`; `t1550_pth_lateral_rules.xml` (v2, com `\\(ADMIN|C)\$$` e `<if_sid>60103, 67017</if_sid>`) ativo no `SIEM01` | `DC01` / `WIN11-CLI01` / `SIEM01` |
| `09:58:47` | Início da **Etapa 2b-A** no `KALI01` | `KALI01` |
| `09:58:54.971`–`.320` | `LOGON ANÔNIMO` permanece em `92652` (nível `6`, sem ruído na `100550`); `WEB01` registra `3`× `ET INFO NTLM` (`86601`) | `WIN11-CLI01` / `WEB01` / `SIEM01` |
| `09:59:04.385`–`.476` | **`100550` (nível `8`, latência `1.028 ms`)** para `SOCLAB\bruno.costa` na `WIN11-CLI01`, seguido de **`8` × `100551` (nível `10`)** (`4`× `ADMIN$` e `4`× `C$`, **`0`× `IPC$`**) | `WIN11-CLI01` / `SIEM01` |
| `09:59:17.947`–`09:59:18.054` | **`100550` (nível `8`, latência `922 ms`)** no `DC01` + `6`× `60104` (`5140` `AUDIT_FAILURE` em shares restritos) + `3`× `67017` (`NETLOGON`/`SYSVOL`) | `DC01` / `SIEM01` |
| `09:59:37`–`10:00:13` | **Etapa 2b-B (`ADMIN$`):** **`100550` (nível `8`, latência `994 ms`)** às `09:59:47.204` + **`100551` (nível `10`, latência `1.013 ms`)** às `09:59:57.063` registrando exatamente `SOCLAB\bruno.costa` acessando `\\*\ADMIN$` | `WIN11-CLI01` / `SIEM01` |
| `10:00:25`–`10:01:02` | **Etapa 2b-C (execução remota `SRJiQsHJ`):** **`100552` (nível `12`)** dispara `3`× (`cd` às `10:00:37.660` em `988 ms`; `whoami` às `10:00:44.142` em `959 ms`; `hostname` às `10:00:48.346` em `976 ms`), acompanhado de **`6` × `100551` (nível `10`, `C$`)** e do disparo da correlação **`100553` (nível `12`, latência `1.044 ms`)** às `10:00:37.696` | `WIN11-CLI01` / `SIEM01` |

---

## 4. Detecção

### Comparativo antes e depois da auditoria + análise heurística

| Vetor / Etapa | Rodada 1 (Baseline nativo) | Rodada 2 (1ª pós-regras) | Rodada 2b (Validação final) | Evolução observada |
|---|---|---|---|---|
| **Pass-the-Hash (`4624` tipo 3, NTLM)** | `6`× `92652` nível `6` (misturando `bruno.costa` com `LOGON ANÔNIMO` e domínio vazio `User:\bruno.costa`) | `0`× `4624` (sobrescrita *Legacy* → *Advanced* na GPO zerou `Audit Logon`) | **`3`× `100550` (nível `8`)** + **`1`× `100553` (nível `12`)**, `LOGON ANÔNIMO` filtrado fora | Domínio corrigido (`SOCLAB\bruno.costa`), remoção de ruído anônimo e escalação automática por repetição (`100553`) |
| **Acesso a `ADMIN$` / `C$` (`5140`)** | **`0` eventos** (`Audit File Share` desligado na GPO) | `18`× `100551` nível `10` (`10`× `C$`, `5`× `ADMIN$`, `3`× `IPC$` indevido) | **`15`× `100551` (nível `10`)**: `10`× `C$` + `5`× `ADMIN$` + **`0`× `IPC$`** | Lacuna 100% fechada, sem ruído de `IPC$` nem de contas `$` |
| **Execução remota via serviço (`7045` + Sysmon)** | `61138` nível `5` + `92052` nível `4` + `92217` nível `6` (máximo nível `6`) | **`3`× `100552` (nível `12`)** (`466–491 ms`) | **`3`× `100552` (nível `12`)** (`959–988 ms`) | Execução como `LocalSystem` elevada de nível `5` para alerta crítico nível `12` (`T1021.002`, `T1569.002`) |
| **Rede IDS (`WEB01` Suricata `8.0.3`)** | `smb` + `dcerpc BIND` no `eve.json`; `3`× `86601` (`ET INFO NTLM`, nível `3`) apenas contra `DC01` | Mesmo padrão (`3`× `86601` nível `3`) | Mesmo padrão (`3`× `86601` nível `3`) | Confirma necessidade de detecção primária no endpoint/AD, com Suricata como evidência *cross-source* |

### Regras de análise heurística criadas ([`t1550_pth_lateral_rules.xml`](../detections/wazuh/t1550_pth_lateral_rules.xml))

1. **`100550` (nível `8`, `T1550`, `T1550.002`, `T1078.002`):** herda de `92652`, exige `eventID = ^4624$`, `logonType = ^3$`, `logonProcessName = ^NtLmSsp` e exclui com `negate="yes"` contas de máquina (`\$`) e sessões anônimas em inglês/português (`ANONYMOUS LOGON`, `LOGON ANÔNIMO`), corrigindo a descrição para `$(win.eventdata.targetDomainName)\$(win.eventdata.targetUserName)`.
2. **`100551` (nível `10`, `T1021`, `T1021.002`):** herda de `<if_sid>60103, 67017</if_sid>`, exige `eventID = ^5140$` e `shareName` casando `(?i)\\(ADMIN|C)\$$` (com barra invertida ancorada para excluir `IPC$`, `SYSVOL` e `NETLOGON`), excluindo contas `$`, anônimas e loopback (`::1`, `127.0.0.1`).
3. **`100552` (nível `12`, `T1021.002`, `T1569`, `T1569.002`):** herda de `61138` (`Event ID 7045`), detecta `imagePath` invocando interpretadores de comando (`%COMSPEC%`, `cmd.exe`, `\bcmd\s+/`, `powershell`, `pwsh`), compartilhamentos administrativos (`C$`, `ADMIN$`) ou scripts `.bat` temporários em `%SYSTEMROOT%`.
4. **`100553` (nível `12`, `T1550.002`, `T1021.002`, `frequency="3"`, `timeframe="180"`):** correlação heurística sobre `100550` agrupando por `targetUserName` e `ipAddress`, escalando para crítico quando a mesma conta realiza 3 ou mais logons remotos NTLM a partir do mesmo IP em 3 minutos.

---

## 5. Análise

### 5.1 Armadilha real de GPO: *Legacy Audit Policy* vs. *Advanced Audit Policy*
Na transição entre a Rodada 1 e a Rodada 2, ativar `Audit File Share` dentro de *Advanced Audit Policy Configuration* na `GPO-SOC-Auditoria-Avancada` fez o Windows aplicar o arquivo `audit.csv` da política avançada e **sobrescrever todas as subcategorias legadas que não estavam configuradas explicitamente** — derrubando `Audit Logon` para `Sem Auditoria` (`Event ID 4624 = 0` na Rodada 2). O próprio módulo SCA (*Security Configuration Assessment*, CIS Benchmark) do Wazuh no `DC01` registrou a transição em tempo real com `19011` (`Ensure 'Audit Logon' is set to 'Success and Failure': Status changed from passed to failed`) e `19010` (`Audit File Share: failed to passed`). A correção — configurar explicitamente `Audit Logon` dentro de *Advanced Audit Policy* — restabeleceu 100% da telemetria `4624` e `5140` simultaneamente.

### 5.2 Por que `5140` (*File Share*) em vez de `5145` (*Detailed File Share*)
Optou-se por auditar apenas **`Audit File Share` (`5140`)** na GPO e manter `Detailed File Share` (`5145`) desabilitado. Enquanto o `5140` gera um evento por conexão ao compartilhamento (`ADMIN$`, `C$`, `IPC$`), o `5145` registra cada arquivo/objeto individual acessado (um simples `ls` em `C:\Windows` produz dezenas/centenas de eventos), gerando sobrecarga de ingestão sem ganho proporcional para detecção de movimentação lateral.

### 5.3 Comportamento real do `4624` em Pass-the-Hash moderno (`keyLength` e `elevatedToken`)
A inspeção do JSON real dos eventos `4624` trouxe dois contraexemplos práticos a heurísticas simplistas comuns em artigos antigos:
- **`keyLength = 128` com `lmPackageName = NTLM V2`:** ferramentas modernas (como `nxc` e `impacket` v0.14) negociam NTLMv2 com sessão cifrada (`keyLength = 128`), de modo que regras baseadas em `keyLength = 0` falhariam completamente neste cenário.
- **`elevatedToken = %%1842` nos dois alvos:** tanto na `WIN11-CLI01` (onde `bruno.costa` é Admin local) quanto no `DC01` (onde é usuário comum), o campo veio `%%1842` ("Sim", indicando token não filtrado por UAC). A distinção confiável de privilégio administrativo efetivo veio da correlação com **`4672`** (`3`× na `WIN11-CLI01` vs. `0`× no `DC01`) e do resultado de **`5140`** (sucesso `100551` na `WIN11-CLI01` vs. `6`× `AUDIT_FAILURE` `60104` no `DC01`).

### 5.4 Assinatura comportamental da execução remota via serviço SMB (`7045` + `7009` + Sysmon)
Na Etapa 1C/2C/2b-C, cada comando executado gerou uma impressão digital consistente em 4 camadas, sem depender do nome aleatório do serviço (`vJJAXOvW`, `HnOPpwBv`, `SRJiQsHJ`) nem do arquivo `.bat`:
1. **`7045` (`100552`, nível `12`):** criação de serviço `LocalSystem` invocando `%COMSPEC% /Q /c echo <cmd> ^> \\%COMPUTERNAME%\C$\__output_<rand> ... > %SYSTEMROOT%\<rand>.bat & ... & del ...`.
2. **`7009` (`61102`, nível `5`):** erro de timeout do *Service Control Manager* (pois `cmd.exe` não implementa a interface de serviço do Windows).
3. **Sysmon `1` (`92052`, nível `4`) e `11` (`92217`, nível `6`):** `services.exe` gerando `cmd.exe` e criando `.bat` na raiz de `C:\Windows\`.
4. **`5140` (`100551`, nível `10`):** leitura imediata do arquivo de saída via `\\*\C$`.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto observado |
|---|---|---|
| IP de origem | `10.10.10.66` | Origem (`KALI01`) das conexões SMB (`445/tcp`) e DCERPC (`135/tcp`) contra `WIN11-CLI01` (`10.10.10.100`) e `DC01` (`10.10.10.10`) |
| Conta comprometida | `SOCLAB\bruno.costa` (`SID: S-1-5-21-3367106019-941128392-990884268-1109`) | Analista de TI (`GG-TI`), Admin local na `WIN11-CLI01`, realizando logons NTLM (`LogonType 3`, `NtLmSsp`) e acessos a `ADMIN$`/`C$` |
| Serviços efêmeros (`7045`) | `vJJAXOvW` (Rodada 1) · `HnOPpwBv` (Rodada 2) · `SRJiQsHJ` (Rodada 2b) | Nomes aleatórios de 8 caracteres executando como `LocalSystem` |
| Padrão de `imagePath` (`7045`) | `%COMSPEC% /Q /c echo ... \\%COMPUTERNAME%\C$\__output_<8chars> ... %SYSTEMROOT%\<8chars>.bat` | Padrão de execução remota sem upload de binário (`smbexec`) com coleta de saída via `C$` |
| Compartilhamentos acessados (`5140`) | `\\*\ADMIN$`, `\\*\C$` | Acessos remotos bem-sucedidos na `WIN11-CLI01` (`100551`) e negados (`60104`) no `DC01` |

*(Nenhuma senha ou hash NT é registrado nos documentos ou evidências deste repositório.)*

---

## 7. Resposta e recomendações

- **Contenção imediata (em ambiente real):**
  - Isolar na rede o host de origem (`10.10.10.66`) e a estação comprometida (`WIN11-CLI01`, `10.10.10.100`, já que houve execução como `NT AUTHORITY\SYSTEM`).
  - Redefinir imediatamente a senha de **`SOCLAB\bruno.costa`** (invalidando o hash NT atual) e revogar sessões ativas.
  - Auditar em todo o domínio outros eventos `4624` (`NtLmSsp`), `5140` (`ADMIN$`/`C$`) e `7045` provenientes de `10.10.10.66` ou da própria `WIN11-CLI01` para descartar pivoteamento adicional, além de checar persistência (serviços, tarefas agendadas, chaves Run).
- **Hardening recomendado no Active Directory e endpoints:**
  - **Restringir NTLM no domínio:** auditar uso de NTLM (`Network security: Restrict NTLM: Audit NTLM authentication in this domain`) e priorizar Kerberos; adicionar contas privilegiadas ao grupo **`Protected Users`** (que bloqueia autenticação NTLM e delegação).
  - **Eliminar privilégio local permanente / segmentar administração (Tiering):** evitar que contas cotidianas como `bruno.costa` tenham permissão de Administrador local fixa; adotar **Windows LAPS** para senhas locais únicas e contas administrativas dedicadas por camada.
  - **Restringir SMB lateral entre estações (microsegmentação):** manter `FPS-SMB-In-TCP-NoScope` bloqueado entre estações comuns no Firewall do Windows, permitindo porta `445/tcp` apenas a partir de servidores de gerenciamento autorizados.
  - **Política de auditoria 100% em *Advanced Audit Policy*:** padronizar todas as subcategorias da `GPO-SOC-Auditoria-Avancada` exclusivamente na seção avançada (evitando conflito com políticas legadas) e monitorar alertas SCA (`19011`) para detectar regressões de auditoria.
- **Artefatos de detecção entregues:**
  - [`detections/wazuh/t1550_pth_lateral_rules.xml`](../detections/wazuh/t1550_pth_lateral_rules.xml) (regras `100550`, `100551`, `100552` e `100553`)
  - Guia de instalação e validação atualizado em [`detections/wazuh/README.md`](../detections/wazuh/README.md)

---

## 8. Evidências

![Pass-the-Hash e enumeração de shares na Rodada 1 no KALI01 com hash redigido](../evidence/t1550/fase3-kali01-t1550-rodada1-pth-shares.png)
*Evidência 1 (Rodada 1 — `KALI01`, sanitizada): autenticação NTLM por hash de `bruno.costa` resultando em `(Pwn3d!)` (`ADMIN$`/`C$` `READ,WRITE`) na `WIN11-CLI01` e acesso restrito (sem privilégio admin) no `DC01`.*

![Execução remota lateral como autoridade nt sistema na Rodada 1 no KALI01](../evidence/t1550/fase3-kali01-t1550-rodada1-smbexec.png)
*Evidência 2 (Rodada 1 — `KALI01`, sanitizada): shell remoto via serviço SMB na `WIN11-CLI01` confirmando execução como `autoridade nt\sistema` (`hostname`, `whoami`).*

![Comprovação local na WIN11-CLI01 de Event ID 5140 igual a zero e detalhes do 7045 na Rodada 1](../evidence/t1550/fase3-win11-t1550-rodada1-lacuna-5140-7045.png)
*Evidência 3 (Rodada 1 — `WIN11-CLI01` PowerShell): prova local da lacuna (`Security EventID 5140 : 0` e `5145 : 0`) e registro completo do Event ID `7045` (`vJJAXOvW`, `LocalSystem`, `%COMSPEC%` + `C$\__output_...`).*

![Resumo de alertas da Rodada 1 no SIEM01 evidenciando teto de nível 6](../evidence/t1550/fase3-siem01-t1550-rodada1-baseline-cli.png)
*Evidência 4 (Rodada 1 — `SIEM01` CLI): contagem agrupada em `alerts.json` confirmando que nenhum alerta passou de nível `6` (`92652` misturando `bruno.costa` com `LOGON ANÔNIMO`, `61138` nível `5`, `92217` nível `6`).*

![Wazuh Dashboard na Rodada 1 durante acesso a ADMIN$ e execução remota](../evidence/t1550/fase3-siem01-t1550-rodada1-baseline-dashboard.png)
*Evidência 5 (Rodada 1 — `SIEM01` Dashboard): visão do analista SOC no baseline durante as Etapas 1B e 1C — ausência total de eventos `5140` e execução como `LocalSystem` subnotificada em níveis `3` a `6`.*

![Confirmação via auditpol na WIN11-CLI01 de Logon e Compartilhamento de arquivos ativos](../evidence/t1550/fase3-win11-t1550-auditoria-logon-fileshare.png)
*Evidência 6 (Correção GPO — `WIN11-CLI01` PowerShell): validação após corrigir a sobrescrita *Legacy* vs. *Advanced Audit Policy*, com `Logon` e `Compartilhamento de arquivos` ambos em `Êxito e Falha`.*

![Validação ao vivo das quatro regras heurísticas 100550 a 100553 no SIEM01 via CLI](../evidence/t1550/fase3-siem01-t1550-rodada2b-alertas-cli.png)
*Evidência 7 (Rodada 2b — `SIEM01` CLI): disparo completo de `100550` (nível `8`), `100551` (nível `10`, apenas `ADMIN$`/`C$`, zero `IPC$` na janela `2026-12-10T09:58:47+`), `100552` (nível `12`, serviço `SRJiQsHJ`) e `100553` (nível `12`, correlação), com `systemTime` para medição de latência (`922–1.044 ms`).*

![Wazuh Dashboard na Rodada 2b mostrando 100550 e 100551 sem IPC$ na Etapa 2b-A](../evidence/t1550/fase3-siem01-t1550-rodada2b-dashboard-pth-shares.png)
*Evidência 8 (Rodada 2b — `SIEM01` Dashboard, Etapa 2b-A): `LOGON ANÔNIMO` mantido fora da `100550`, `ET INFO NTLM` na `WEB01`, `100550` (nível `8`, `SOCLAB\bruno.costa`) e rajada `100551` (nível `10`) restrita a `ADMIN$` e `C$`.*

![Wazuh Dashboard na Rodada 2b mostrando 100552 e 100553 nível 12 na Etapa 2b-C](../evidence/t1550/fase3-siem01-t1550-rodada2b-dashboard-exec-corr.png)
*Evidência 9 (Rodada 2b — `SIEM01` Dashboard, Etapa 2b-C): visão do analista SOC com alertas críticos **`100552` (nível `12`)** para criação de serviço malicioso e **`100553` (nível `12`)** para atividade repetida de Pass-the-Hash, correlacionados a `100551` (`C$`) e Sysmon.*

---

## 9. Lições aprendidas

- **Severidade importa tanto quanto existir o log:** na Rodada 1, o Windows e o Sysmon já registravam a execução remota (`7045`, Sysmon `1` e `11`), mas tudo ficava entre nível `3` e `6` no Wazuh — invisível em filas de triagem de alta criticidade até a criação das regras heurísticas `100550`–`100553`.
- **Nunca misturar *Legacy* e *Advanced Audit Policy* em GPOs:** editar uma única subcategoria avançada (`Audit File Share`) derrubou `Audit Logon` (`4624`) em todo o domínio. Validar `auditpol` antes e depois de toda alteração de GPO (e acompanhar alertas SCA `19011`) evita regressões silenciosas de telemetria.
- **Regex sem âncora gera falso positivo em produção:** o teste ao vivo pegou imediatamente que `(ADMIN|C)\$$` casa `IPC$` (porque termina em `C$`); ancorar a barra invertida `\\(ADMIN|C)\$$` eliminou o ruído mantendo 100% da detecção em `ADMIN$` e `C$`.
- **Validar hipóteses contra o evento real antes de escrever regras:** inspecionar o JSON real do `4624` nos dois hosts evitou construir uma regra quebrada baseada em `keyLength = 0` ou `elevatedToken = %%1842`, mantendo a detecção fiel ao comportamento real do Windows 11 e Windows Server 2022.
