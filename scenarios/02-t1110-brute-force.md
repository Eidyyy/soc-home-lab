# Cenário 02: Força bruta e Password Spraying (`T1110` — SSH, SMB e RDP)

| Campo | Valor |
|---|---|
| Datas das execuções | `2026-12-02` (Rodadas 1, 2A e 2B) · `2026-12-03` (Rodada 3 e validação ao vivo da regra `100531`) |
| Técnicas (MITRE ATT&CK) | `T1110`: Brute Force · `T1110.001`: Password Guessing · `T1110.003`: Password Spraying (Tática: Credential Access) |
| Origem | `KALI01` (`10.10.10.66`) |
| Alvos | `WEB01` (`10.10.10.20` — SSH `22/tcp`), `DC01` (`10.10.10.10` — SMB `445/tcp`) e `WIN11-CLI01` (`10.10.10.100` — RDP `3389/tcp`) |
| Método de detecção | Regras nativas do Wazuh (`5763`, `2502`, `60204`) + **análise heurística** customizada (`100521`, `100530` e `100531`) correlacionando telemetria de endpoint (`journald`, Event ID `4625`) e rede (Suricata `8.0.3`) |
| Severidade avaliada | **Alta** (tentativas automatizadas de acesso a contas de sistema e de domínio, incluindo *Password Spraying* em contas corporativas) |
| Status do cenário | **Concluído** (Rodadas 1, 2A, 2B, 3 e validação pós-regras concluídas) |

---

## 1. Resumo

Foram simuladas tentativas automatizadas de autenticação inválida contra três serviços críticos da rede corporativa — **SSH** (`WEB01`), **SMB** (`DC01`, em modo vertical e *Password Spraying*) e **RDP** (`WIN11-CLI01`) — para avaliar a cobertura nativa do Wazuh `4.14.10` e do Suricata `8.0.3`, identificar lacunas reais de visibilidade e aplicar correções baseadas em **análise heurística**:

1. **Rodada 1 — SSH na `WEB01` (`T1110.001`):** detectada em duas camadas — no **1º segundo** pelo Suricata (`sid:2006546 — ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack`) e em **~7 segundos** pelo agente Linux via `journald` (regra nativa `5763` nível `10`, além de `2502` nível `10`). A rodada expôs **duas lacunas**: (a) a regra `100519` do Cenário 01 rebaixava `sid:2006546` para `T1046` nível `5`; (b) a penalidade nativa `PerSourcePenalties` do OpenSSH `9.8+` (`srclimit_penalise` / `drop connection ... penalty: failed authentication`) caía na regra `1002` (nível `2`) e não gerava alerta no SIEM.
2. **Rodadas 2A e 2B — SMB no `DC01` (`T1110.001` e `T1110.003`):** o pré-voo revelou `LockoutThreshold = 0` no AD (ausência de política de bloqueio de conta). Na **Rodada 2A** (16 tentativas contra `ana.silva`), a regra nativa `60204` (nível `10`) disparou duas vezes em **~108–152 ms**. Já na **Rodada 2B** (*Password Spraying* em ondas de 4 contas), a 1ª onda passou **sem alerta de correlação** porque a `60204` exige `8` falhas em `240 s`.
3. **Rodada 3 — RDP na `WIN11-CLI01` (`T1110.001`):** com o NLA (*Network Level Authentication* / CredSSP) ativo no Windows 11, todas as 32 falhas `4625` vieram com **`LogonType 3`** (idêntico a SMB, e não `LogonType 10`), sem Event ID `140` no `RdpCoreTS/Operational` (canal também não coletado pelo agente Wazuh). Ainda assim, a correlação temporal (~450 ms) com os alertas do Suricata na `WEB01` (`ET INFO RDP - Response To External Host`, em modo promíscuo na `VMnet2`) comprovou o vetor RDP.
4. **Fechamento com análise heurística (`100521`, `100530` e `100531`):** criadas e validadas três regras customizadas — `100521` e `100530` validadas via `wazuh-logtest`, e `100531` (*Password Spraying* Windows, `3+` contas distintas do mesmo IP em `5 min`) validada **ao vivo** no `DC01`, disparando nível `10` (`T1110.003`) em **30 ms** após apenas 3 tentativas falhas (cenário em que a `60204` permaneceu silenciosa).

---

## 2. Pré-voo e desenho dos testes

Antes da execução, foram verificados os pré-requisitos operacionais em todas as cinco VMs:
- **Sincronização de relógio:** todas as VMs confirmadas em `UTC-3` (`America/Sao_Paulo` no Linux e `E. South America Standard Time` no Windows).
- **Saúde dos agentes (`SIEM01`):** `agent_control -l` confirmou `WIN11-CLI01` (`001`), `DC01` (`002`) e `WEB01` (`003`) como `Active`.
- **Coleta na `WEB01`:** `/var/log/auth.log` presente e agente Wazuh configurado com `<log_format>journald</log_format>`.
- **Política de bloqueio no `DC01`:** `Get-ADDefaultDomainPasswordPolicy` retornou `LockoutThreshold = 0`, `LockoutDuration = 00:30:00` e `LockoutObservationWindow = 00:30:00` (contas não bloqueiam por tentativas erradas).
- **Serviço RDP na `WIN11-CLI01`:** inicialmente desativado (porta `3389` sem socket em `Listen`); habilitado via interface gráfica (**Configurações → Sistema → Área de Trabalho Remota**) antes da Rodada 3.

### Escopo controlado de cada rodada

Todas as execuções ocorreram a partir do `KALI01` (`10.10.10.66`) contra contas de laboratório com credenciais fictícias inválidas (sem comprometimento de senha real), registrando marcações ISO-8601 (`date -Is`) antes e depois em `~/evidence/t1110/`:

| Rodada | Data | Alvo e protocolo | Padrão testado | Contas alvo |
|---|---|---|---|---|
| **1** | `2026-12-02` | `WEB01` (`10.10.10.20:22`, SSH) | `T1110.001` — rajadas rápidas de tentativas de senha inválida + re-tentativa imediata | `root` |
| **2A** | `2026-12-02` | `DC01` (`10.10.10.10:445`, SMB) | `T1110.001` — 2 rajadas de 16 tentativas contra uma única conta de domínio | `ana.silva` |
| **2B** | `2026-12-02` | `DC01` (`10.10.10.10:445`, SMB) | `T1110.003` — 3 ondas de *Password Spraying* (1 senha fictícia por onda) | `ana.silva`, `bruno.costa`, `carla.souza` (+ entrada vazia) |
| **3** | `2026-12-03` | `WIN11-CLI01` (`10.10.10.100:3389`, RDP) | `T1110.001` — 2 ondas de 16 tentativas falhas via RDP com NLA ativo | `ana.silva` |
| **Validação `100531`** | `2026-12-03` | `DC01` (`10.10.10.10:445`, SMB) | `T1110.003` — **1 única onda** de 3 tentativas (1 por usuário) pós-deploy das regras | `ana.silva`, `bruno.costa`, `carla.souza` |

### Comandos defensivos de coleta e verificação utilizados

```bash
# WEB01 — inspecionar logs do serviço SSH no journald e alertas do Suricata
sudo journalctl -u ssh --since "2026-12-02 14:10:00" --no-pager
sudo grep '"10.10.10.66"' /var/log/suricata/eve.json | grep '"event_type":"alert"' | grep '2026-12-02T14:1'

# SIEM01 — extrair alertas da WEB01 com MITRE ATT&CK
sudo grep '"WEB01"' /var/ossec/logs/alerts/alerts.json | jq -r \
  'select(.timestamp >= "2026-12-02T14:17:00" and .timestamp <= "2026-12-02T14:20:00") | [.timestamp, .rule.id, .rule.level, ((.rule.mitre.id // ["-"]) | join(",")), .rule.description, (.data.srcip // .data.src_ip // "-")] | @tsv'
```

```powershell
# DC01 / WIN11-CLI01 — consultar Event ID 4625 (falha de logon) com SubStatus hexadecimal
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 30 |
  Select-Object TimeCreated, Id,
    @{N='TargetUser';E={$_.Properties[5].Value}},
    @{N='LogonType';E={$_.Properties[10].Value}},
    @{N='SourceIP';E={$_.Properties[19].Value}},
    @{N='SubStatus';E={'0x{0:X}' -f $_.Properties[9].Value}} |
  Format-Table -AutoSize
```

---

## 3. Linha do tempo (UTC-3)

### Rodada 1 — `2026-12-02` (SSH na `WEB01` — `10.10.10.20:22`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:17:26` | Início da rajada de 8 tentativas falhas SSH contra `root` em `10.10.10.20:22` | `KALI01` |
| `14:17:27.093`–`.104` | Suricata dispara 3 assinaturas em ~1 s: `ET SCAN Potential SSH Scan` (`sid:2001219`), `OUTBOUND` (`sid:2003068`) e **`ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack`** (`sid:2006546`, cliente `libssh_0.12.2`), todas classificadas pela `100519` (nível `5`, `T1046`) | `WEB01` (`eve.json`) / `SIEM01` |
| `14:17:28`–`14:17:33` | `sshd-session` registra falhas `Failed password for root from 10.10.10.66`; Wazuh gera `5503` (PAM), `5557` (`unix_chkpwd`) e `7` × `5760` (`sshd: authentication failed`, nível `5`) | `WEB01` (`journald`) / `SIEM01` |
| `14:17:33.104` | **Disparo da regra nativa `5763` (nível `10`, `T1110`):** `sshd: brute force trying to get access to the system. Authentication failed.` (~7 s após início) | `SIEM01` (`alerts.json`) |
| `14:17:33` | OpenSSH `9.8+` ativa penalidade nativa: `srclimit_penalise: 10.10.10.66/32: activating ipv4 penalty of 16 seconds for penalty: failed authentication` (**0 alertas no Wazuh**) | `WEB01` (`journald`) |
| `14:17:44`–`14:17:45` | Nova tentativa dentro dos 16 s é derrubada pelo `sshd` (`drop connection #0 ... penalty: failed authentication`), gerando `Connection reset by peer` na origem e `86601` (`SURICATA SSH invalid banner`) na rede | `WEB01` (`journald` / `eve.json`) / `SIEM01` |
| `14:18:45`–`14:19:21` | Tentativas adicionais fora da janela de penalidade geram novos `5503`/`5557`/`5760` e disparam **`2502` (nível `10`, `T1110`)** às `14:19:09.113` (`syslog: User missed the password more than one time`) | `WEB01` / `SIEM01` |

### Rodadas 2A e 2B — `2026-12-02` (SMB no `DC01` — `10.10.10.10:445`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:44:09.316` | **Rodada 2A (execução 1):** abertura de sessão anônima SMB dispara `92652` (nível `6`, `ANONYMOUS LOGON`, `4624`) | `DC01` / `SIEM01` |
| `14:44:19.191`–`.408` | 16 eventos `4625` (`LogonType 3`, `0xC000006A`) contra `ana.silva` → `14` × `60122` (nível `5`) + **`2` × `60204` (nível `10`, `T1110`)** às `.299` (~108 ms) e `.408` | `DC01` / `SIEM01` |
| `14:46:50.692`–`.986` | **Rodada 2A (execução 2):** `92652` + 16 × `4625` contra `ana.silva` → `14` × `60122` + **`2` × `60204` (nível `10`)** às `.845` (~152 ms) e `.986` | `DC01` / `SIEM01` |
| `14:51:01.284`–`.558` | **Rodada 2B (onda 1 — spraying):** `92652` (`ANONYMOUS LOGON`) no `DC01` e `3` × `86601` (`ET INFO NTLM Session Setup`) capturados pelo Suricata na `WEB01` | `DC01` / `WEB01` / `SIEM01` |
| `14:51:10.157`–`.205` | 4 eventos `4625` contra `ana.silva`, `carla.souza`, `bruno.costa` (`0xC000006A`) e usuário vazio (`0xC0000064`) → apenas `4` × `60122` (**nenhum alerta nível 10 disparado**) | `DC01` / `SIEM01` |
| `14:51:51`–`14:52:01` | **Rodada 2B (onda 2):** `92652` + 4 novos `4625` → ao acumular a 8ª falha dentro de 240 s, dispara **`60204` (nível `10`, `T1110`)** às `14:52:01.001` | `DC01` / `SIEM01` |
| `14:52:36`–`14:52:46` | **Rodada 2B (onda 3):** `92652` + 4 novos `4625` → apenas `4` × `60122` (sem novo `60204`) | `DC01` / `SIEM01` |
| `14:53:57.719` | Alerta **`92213` (nível `15`, Sysmon ID `11`)** no `DC01` — investigado e confirmado como **falso positivo** (`powershell.exe` criando `__PSScriptPolicyTest_*.ps1`) | `DC01` / `SIEM01` |

### Rodada 3 e validação ao vivo da `100531` — `2026-12-03`

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `09:45:51.999`–`09:47:24.006` | **Rodada 3 (onda 1 — RDP na `WIN11-CLI01`):** 16 eventos `4625` (`LogonType 3`, `ana.silva`, `10.10.10.66`) → `14` × `60122` + **`2` × `60204` (nível `10`)** às `09:46:34.231` (~42 s) e `09:47:24.006` | `WIN11-CLI01` / `SIEM01` |
| `09:48:37.636`–`09:50:08.528` | **Rodada 3 (onda 2):** 16 eventos `4625` (`LogonType 3`, `ana.silva`) → `14` × `60122` + **`2` × `60204` (nível `10`)** às `09:49:20.263` e `09:50:08.528`; a cada tentativa, o Suricata na `WEB01` disparou `86601` (`ET INFO RDP - Response To External Host`) ~450–536 ms antes do `4625` | `WIN11-CLI01` / `WEB01` / `SIEM01` |
| `12:22`–`12:27` | Deploy de `100521` (`suricata_custom_rules.xml`), `100530` e `100531` (`t1110_brute_force_rules.xml`) no `SIEM01`; sintaxe aprovada em `wazuh-analysisd -t` e regras `100521`/`100530` validadas no `wazuh-logtest` | `SIEM01` |
| `13:59:24.653`–`.683` | **Validação ao vivo da `100531` (`DC01`):** 1 única onda de 3 falhas (`ana.silva`, `bruno.costa`, `carla.souza`) → `2` × `60122` + **`1` × `100531` (nível `10`, `T1110`, `T1110.003`)** em **30 ms**, sem disparo da `60204` | `DC01` / `SIEM01` |

---

## 4. Detecção

### Comparativo entre protocolos, camadas e antes/depois

| Vetor / Rodada | Telemetria de endpoint | Telemetria de rede (Suricata `WEB01`) | Alerta nativo Wazuh | Lacuna identificada | Regra de análise heurística aplicada |
|---|---|---|---|---|---|
| **SSH (`WEB01`) — Rodada 1** | `journald` (`sshd-session`, `PAM`, `unix_chkpwd`, `PerSourcePenalties`) | `sid:2001219`, `2003068`, **`2006546`** (`LibSSH ... BruteForce`), `2228000` | `5760`/`5503`/`5557` (nv 5); **`5763`** (nv 10, ~7 s); **`2502`** (nv 10) | (1) `sid:2006546` caía em `100519` (`T1046`, nv 5); (2) `srclimit_penalise` / `drop connection` caía em `1002` (nv 2, descartado) | **`100521`** (nv 8, `T1110.001`) e **`100530`** (nv 8, `T1110.001`) — validadas no `wazuh-logtest` |
| **SMB vertical (`DC01`) — Rodada 2A** | Windows Security `4625` (`LogonType 3`, `0xC000006A`) + `4624` (`ANONYMOUS LOGON`) | `ET INFO NTLM Session Setup` (`86601`, nv 3) | `60122` (nv 5), `92652` (nv 6), **`60204`** (nv 10, ~108–152 ms) | `LockoutThreshold = 0` no AD; `60122` mapeada para `T1531` | Cobertura nativa eficaz para volume ≥ 8 em 240 s; recomendado hardening de lockout |
| **SMB *Password Spraying* (`DC01`) — Rodada 2B** | Windows Security `4625` (`LogonType 3`) contra contas distintas | `ET INFO NTLM Session Setup` (`86601`, nv 3) | `60122` (nv 5); `60204` **não disparou** na 1ª onda (4 contas) nem na 3ª | *Spraying* espaçado (< 8 falhas em 240 s) passa despercebido pela `60204` | **`100531`** (nv 10, `T1110.003` — `3+` contas distintas pelo mesmo IP em 5 min) — **validada ao vivo em 30 ms** |
| **RDP (`WIN11-CLI01`) — Rodada 3** | Windows Security `4625` (**`LogonType 3`** via NLA/CredSSP); `RdpCoreTS` ID `140` ausente | **`ET INFO RDP - Response To External Host`** (`86601`, nv 3) ~450 ms antes de cada `4625` | `60122` (nv 5) e **`60204`** (nv 10, ~42 s) | Agente `WIN11-CLI01` não coleta `RdpCoreTS/Operational`; `4625` sozinho não distingue RDP (NLA) de SMB | Correlação cross-source (`WIN11-CLI01` `4625` + `WEB01` Suricata `ET INFO RDP`) resolveu a ambiguidade |

### Regras customizadas criadas e validadas

1. **`100521` ([`suricata_custom_rules.xml`](../detections/wazuh/suricata_custom_rules.xml)):** filha de `100519`, usa `<field name="alert.signature" type="pcre2">(?i)brute\s*force</field>` para elevar assinaturas `ET SCAN` de força bruta explícita (como `sid:2006546`) para **nível `8`**, mapeadas em `T1110` e `T1110.001`.
2. **`100530` ([`t1110_brute_force_rules.xml`](../detections/wazuh/t1110_brute_force_rules.xml)):** filha de `5700` (decoder `sshd`), casa `srclimit_penalise:|penalty: failed authentication` e eleva para **nível `8`** (`T1110`, `T1110.001`) a ativação da contenção nativa `PerSourcePenalties` do OpenSSH `9.8+`.
3. **`100531` ([`t1110_brute_force_rules.xml`](../detections/wazuh/t1110_brute_force_rules.xml)):** regra de **análise heurística** (`level="10"`, `frequency="3"`, `timeframe="300"`) sobre `<if_matched_sid>60122</if_matched_sid>` com `<same_field>win.eventdata.ipAddress</same_field>` e `<different_field>win.eventdata.targetUserName</different_field>`, mapeada para `T1110` e `T1110.003`.

---

## 5. Análise

### 5.1 Defesa nativa do OpenSSH `9.8+` e silêncio no SIEM
Durante a Rodada 1, a segunda rajada SSH contra a `WEB01` foi interrompida imediatamente com `Connection reset by peer`. A inspeção do `journald` explicou o comportamento com evidência direta: às `14:17:33`, o daemon `sshd` (OpenSSH `9.8+` no Ubuntu `26.04.1 LTS`) ativou sua defesa nativa `PerSourcePenalties` (`srclimit_penalise: 10.10.10.66/32: activating ipv4 penalty of 16 seconds for penalty: failed authentication`) e descartou a conexão seguinte às `14:17:45` (`drop connection #0`). Ao submeter essas duas linhas reais ao `wazuh-logtest`, ficou comprovado que o Wazuh `4.14.10` as enquadrava na regra genérica `1002` (nível `2`, abaixo do limiar de alerta `3`), ocultando do SOC um indicador de altíssima confiança de que o próprio endpoint entrou em contenção. A regra `100530` fechou essa lacuna.

### 5.2 Por que *Password Spraying* escapou da `60204`
A inspeção do arquivo nativo `/var/ossec/ruleset/rules/0580-win-security_rules.xml` confirmou que a regra `60204` usa `frequency="$MS_FREQ"` (`8`) em `timeframe="240"` agrupada apenas por `<same_field>win.eventdata.ipAddress</same_field>`. Na Rodada 2B, cada onda testou `3` usuários válidos (`ana.silva`, `bruno.costa`, `carla.souza`) + `1` entrada vazia (`0xC0000064`), totalizando `4` eventos `60122` — metade do limiar da `60204`. Um atacante disciplinado que espaçasse as ondas em 5 minutos nunca acionaria a `60204`. Ao adicionar `<different_field>win.eventdata.targetUserName</different_field>` com `frequency="3"` em `300 s` na regra `100531`, o primeiro ciclo de 3 contas distintas disparou imediatamente (`30 ms` entre a 1ª e a 3ª falha).

### 5.3 Ambiguidade do `LogonType 3` no RDP com NLA
Na Rodada 3, todas as 32 falhas `4625` na `WIN11-CLI01` apresentaram `LogonType 3` (Network) em vez de `LogonType 10` (RemoteInteractive), pois com NLA (*CredSSP*) a autenticação ocorre antes da abertura da sessão gráfica. Além disso, o canal `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` não gerou Event ID `140` e não estava configurado no `ossec.conf` do agente. O fator decisivo na investigação foi a correlação temporal com o Suricata da `WEB01` (que, operando com a placa `ens33` em modo promíscuo na `VMnet2`, enxergou o tráfego da rede virtual): cada evento `4625` na `WIN11-CLI01` foi precedido em **451–536 ms** pelo alerta `86601` (`ET INFO RDP - Response To External Host`), provando o protocolo RDP.

### 5.4 Triagem de falsos positivos e ruídos observados durante a investigação
Durante a análise dos logs no Dashboard, alertas de severidade média e crítica surgiram no mesmo recorte temporal e foram investigados antes de qualquer descarte:
- **Regra `92213` (nível `15` — `Executable file dropped in folder commonly used by malware`) no `DC01` às `14:53:57.719` e `13:41:12.360`:** inspeção dos campos `image` e `targetFilename` (Sysmon Event ID `11`) comprovou tratar-se de `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` criando `C:\Users\Administrator\AppData\Local\Temp\__PSScriptPolicyTest_*.ps1` — verificação nativa que o PowerShell executa ao iniciar para checar AppLocker/WDAC (coincidindo com a abertura do PowerShell para coleta de evidências). Outra rajada da `92213` às `08:17:39–40` veio de `cleanmgr.exe` (`SilentCleanup`) extraindo DLLs do DISM em `Temp`.
- **Regra `92217` (nível `6` — `Executable dropped in Windows root folder`) no `DC01` às `14:51:23` e `14:51:41`:** confirmada como `C:\Program Files\Windows Defender\MpCmdRun.exe` gravando `mpam-*.exe` em `Temp` durante rotina de verificação de definições do Defender.
- **Regra `92652` (nível `6` — `possible pass-the-hash attack`) no `DC01`:** disparou com `User:\ANONYMOUS LOGON` (`4624`) antes de cada rajada SMB. Embora legítima como indicador de reconhecimento SMB vindo de `10.10.10.66`, não representava Pass-the-Hash efetivo, mas sim negociação de sessão anônima prévia às tentativas de senha.
- **Regra `86601` (`ET INFO Spotify P2P Client`) na `WEB01`:** ruído recorrente já catalogado no Cenário 01 (`10.10.10.1`).

Todos os casos benignos foram registrados para a **Fase 4 (tuning e redução de falsos positivos)**.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto observado |
|---|---|---|
| IP de origem | `10.10.10.66` (`KALI01`) | Origem de todas as tentativas SSH (`22/tcp`), SMB (`445/tcp`) e RDP (`3389/tcp`) |
| Contas alvo | `root` (`WEB01`); `ana.silva`, `bruno.costa`, `carla.souza` (`soclab.local`) | Alvos de *Password Guessing* e *Password Spraying* |
| Fingerprint SSH | `libssh_0.12.2` (SSH `2.0`) | Capturado pelo Suricata nos fluxos da Rodada 1 (`eve.json`) |
| Códigos NTSTATUS | `0xC000006A` (senha incorreta — conta válida) · `0xC0000064` (usuário inexistente) | Campo `SubStatus` nos Event ID `4625` do `DC01` (revela enumeração implícita de contas válidas) |
| Assinaturas IDS | `sid:2001219`, `sid:2003068`, `sid:2006546` (SSH) · `ET INFO NTLM` · `ET INFO RDP` | Suricata `8.0.3` na `WEB01` |

---

## 7. Resposta e recomendações

- **Contenção imediata (em ambiente real):**
  - Bloquear o IP de origem `10.10.10.66` no firewall de perímetro/host e isolar a estação comprometida para investigação forense.
  - Auditar Event ID `4624` (Windows) e `5715` (`sshd: authentication success`) para confirmar que nenhuma tentativa obteve sucesso antes da contenção.
- **Hardening recomendado:**
  - **Active Directory (`DC01`):** configurar **Account Lockout Policy** na *Default Domain Policy* (hoje `LockoutThreshold = 0`), por exemplo `LockoutThreshold = 5`, `LockoutDuration = 15 min` e `LockoutObservationWindow = 15 min`, equilibrando proteção contra força bruta e risco de bloqueio em massa (*DoS*) em *Password Spraying*.
  - **SSH (`WEB01`):** desabilitar autenticação por senha (`PasswordAuthentication no`) e login direto de `root` (`PermitRootLogin no`), mantendo apenas chaves SSH e preservando `PerSourcePenalties` ativo.
  - **RDP (`WIN11-CLI01`):** restringir a porta `3389/tcp` no Windows Firewall apenas a hosts/sub-redes de gerenciamento, limitar o grupo *Remote Desktop Users* ao princípio do menor privilégio e manter NLA obrigatório.
  - **Coleta de logs Windows:** avaliar a inclusão do canal `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` no `ossec.conf` dos agentes onde o RDP estiver habilitado.
- **Regras de detecção criadas/atualizadas:**
  - [`detections/wazuh/suricata_custom_rules.xml`](../detections/wazuh/suricata_custom_rules.xml) (regra `100521`)
  - [`detections/wazuh/t1110_brute_force_rules.xml`](../detections/wazuh/t1110_brute_force_rules.xml) (regras `100530` e `100531`)
  - Documentação de instalação e validação em [`detections/wazuh/README.md`](../detections/wazuh/README.md)

---

## 8. Evidências

![Política padrão de bloqueio de conta no DC01 com LockoutThreshold zerado](../evidence/fase3/fase3-dc01-t1110-politica-lockout.png)
*Evidência 1 (Pré-voo — `DC01`): `Get-ADDefaultDomainPasswordPolicy` confirmando `LockoutThreshold = 0` no domínio `soclab.local`.*

![Alertas de autenticação SSH e regra 2502 nível 10 na WEB01](../evidence/fase3/fase3-siem01-t1110-rodada1-ssh-alertas.png)
*Evidência 2 (Rodada 1 — `SIEM01`): Dashboard do Wazuh exibindo falhas `5760`, `5503`, `5557` e correlação `2502` (nível 10) vindas do `journald` da `WEB01`.*

![Eventos 4625 das Rodadas 2A e 2B no DC01 via PowerShell](../evidence/fase3/fase3-dc01-t1110-rodada2-4625-powershell.png)
*Evidência 3 (Rodadas 2A e 2B — `DC01`): `Get-WinEvent` filtrando Event ID `4625` (`LogonType 3`, origem `10.10.10.66`), distinguindo `0xC000006A` (conta existente) de `0xC0000064` (usuário vazio/inexistente).*

![Rodada 2B no Dashboard com 1ª onda sem 60204 e alertas NTLM do Suricata](../evidence/fase3/fase3-siem01-t1110-rodada2-smb-ntlm-suricata.png)
*Evidência 4 (Rodada 2B — `SIEM01`): 1ª onda de spraying (`14:51:10`) gerando apenas `60122` sem `60204`, alertas `ET INFO NTLM` na `WEB01` e disparo da `60204` somente na 2ª onda (`14:52:01`).*

![Rodada 2B e falso positivo nível 15 da regra 92213 no DC01](../evidence/fase3/fase3-siem01-t1110-rodada2-smb-e-fp-92213.png)
*Evidência 5 (Rodada 2B — `SIEM01`): alerta `92213` (nível 15) no `DC01` às `14:53:57`, posteriormente comprovado como falso positivo legítimo do `powershell.exe` (`__PSScriptPolicyTest_*.ps1`).*

![Correlação entre WIN11-CLI01 (60122/60204) e WEB01 Suricata (ET INFO RDP)](../evidence/fase3/fase3-siem01-t1110-rodada3-rdp-correlacao.png)
*Evidência 6 (Rodada 3 — `SIEM01`): pareamento temporal (~450–536 ms) entre alertas `ET INFO RDP - Response To External Host` na `WEB01` e `60122`/`60204` (`4625`, `LogonType 3`) na `WIN11-CLI01`.*

![Validação ao vivo da regra heurística 100531 no Wazuh Dashboard](../evidence/fase3/fase3-siem01-t1110-regra-100531-dashboard.png)
*Evidência 7 (Pós-deploy — `SIEM01` Dashboard): regra customizada de análise heurística **`100531` (nível 10)** disparando no `DC01` após apenas 3 falhas contra contas distintas.*

![Validação em linha de comando da regra 100531 no alerts.json](../evidence/fase3/fase3-siem01-t1110-regra-100531-cli.png)
*Evidência 8 (Pós-deploy — `SIEM01` CLI): consulta `jq` em `alerts.json` confirmando disparo da `100531` (`T1110,T1110.003`) em **30 ms** (`13:59:24.653` → `.683`) sobre `ana.silva`, `bruno.costa` e `carla.souza`.*

### Registros textuais de execução (`evidence/t1110/`)
- [`evidence/t1110/rodada1-ssh.txt`](../evidence/t1110/rodada1-ssh.txt) — janela de tempo da Rodada 1 (`2026-12-02T13:54:46`–`14:23:08`)
- [`evidence/t1110/rodada2a-smb.txt`](../evidence/t1110/rodada2a-smb.txt) — registro da Rodada 2A (SMB vertical contra `ana.silva`, exibindo `signing:True`, `SMBv1:None` e `Null Auth:True`)
- [`evidence/t1110/rodada2b-smb-spray.txt`](../evidence/t1110/rodada2b-smb-spray.txt) — registro da Rodada 2B (*Password Spraying* SMB)
- [`evidence/t1110/rodada3-rdp.txt`](../evidence/t1110/rodada3-rdp.txt) — registro da Rodada 3 (RDP contra `WIN11-CLI01`, `09:48:29`–`09:50:07`, `0` senhas válidas)
- [`evidence/t1110/usuarios.txt`](../evidence/t1110/usuarios.txt) — lista de contas de laboratório testadas (`ana.silva`, `bruno.costa`, `carla.souza`)

---

## 9. Lições aprendidas

- **Força bruta vertical ≠ *Password Spraying*:** regras baseadas só em volume bruto (`60204`, 8 falhas em 240 s) funcionam bem para força bruta rápida em 1 conta, mas falham contra *Password Spraying* lento. Correlacionar **mesmo IP + diferentes contas** (`100531`) via **análise heurística** muda completamente a capacidade de detecção.
- **Regras customizadas precisam evoluir com novos cenários:** uma regra ampla criada no Cenário 01 (`100519` para `^ET SCAN`) acabou classificando um alerta de força bruta SSH (`sid:2006546`) como varredura `T1046` nível 5; especializar com uma regra filha (`100521`) resolveu sem quebrar a detecção de `T1046`.
- **Sistemas modernos mudam o formato dos logs:** o `PerSourcePenalties` do OpenSSH `9.8+` (Ubuntu `26.04`) ainda não tinha regra no Wazuh `4.14.10` e caía em nível `2` (`1002`), e o NLA/CredSSP no Windows 11 faz falhas RDP aparecerem como `LogonType 3`. Validar em laboratório e testar no `wazuh-logtest` evita pontos cegos silenciosos.
- **Nunca descartar (nem escalar) um alerta crítico sem evidência:** o alerta nível `15` (`92213`) durante a Rodada 2 parecia alarmante à primeira vista, mas a inspeção de `image` e `targetFilename` em 10 segundos provou que era o comportamento nativo do `powershell.exe` (`__PSScriptPolicyTest_*.ps1`).
