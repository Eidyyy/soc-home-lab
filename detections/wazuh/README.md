# Detecções customizadas no Wazuh (`T1046`, `T1110`, `T1558.003`, `T1550.002` / `T1021.002`, `T1053.005` e `T1048`)

Artefatos desenvolvidos e validados no **SOC Home Lab** usando **análise heurística** nos cenários da Fase 3:
1. **Cenário 01 (`T1046` — Varredura de rede e serviços):**
   - **Endpoints Windows (`DC01` e `WIN11-CLI01`):** regra `100510` sobre `pfirewall.log` (Rodada 2/2b).
   - **Sensor de rede Linux (`WEB01` com Suricata `8.0.3`):** regras `100519` e `100520` sobre `/var/log/suricata/eve.json` (Rodada 3/3b).
2. **Cenário 02 (`T1110` — Força bruta e Password Spraying):**
   - **Sensor de rede Linux (`WEB01` Suricata):** regra `100521` elevando assinaturas `ET SCAN` de força bruta explícita (`sid:2006546`) para `T1110` nível `8`.
   - **Endpoint Linux (`WEB01` OpenSSH `9.8+`):** regra `100530` alertando penalidade nativa `PerSourcePenalties` (`srclimit_penalise` / `penalty: failed authentication`).
   - **Endpoints Windows (`DC01` e `WIN11-CLI01`):** regra heurística `100531` detectando *Password Spraying* (`T1110.003`) sobre `60122` (`Event ID 4625`) com `3+` contas distintas pelo mesmo IP em 5 minutos.
3. **Cenário 03 (`T1558.003` — Kerberoasting):**
   - **Controlador de domínio (`DC01`, Event ID `4769`):** regras heurísticas `100540` (nível `10`, TGS com criptografia RC4 `0x17` contra conta de serviço) e `100541` (nível `12`, correlação de `3+` requisições em `120 s`), herdando de `60106, 92651` para contornar o silenciamento nativo da `92651` (`level="0"`).
4. **Cenário 04 (`T1550.002` / `T1021.002` — Pass-the-Hash e movimentação lateral SMB):**
   - **Endpoints Windows (`WIN11-CLI01` e `DC01`, Event IDs `4624`, `5140`, `7045`):** regras heurísticas `100550` (nível `8`, logon de rede NTLM de conta de usuário real), `100551` (nível `10`, acesso remoto a `ADMIN$`/`C$`), `100552` (nível `12`, criação de serviço suspeito para execução remota lateral) e `100553` (nível `12`, correlação de `3+` logons remotos NTLM em `180 s`).
5. **Cenário 05 (`T1053.005` — Persistência e execução via tarefa agendada):**
   - **Endpoints Windows (`WIN11-CLI01` e `DC01`, Event IDs `4698`, `4699`, `TaskScheduler/Operational` `106`/`140`/`141`/`142` e Sysmon `1`):** regras heurísticas `100560` (nível `8`, criação fora da árvore Microsoft), `100561` (nível `10`, `taskContent` com interpretador/LOLBin ou caminho suspeito), `100562` (nível `8`, `schtasks.exe /create` ou `/change` no Sysmon), `100563` (nível `8`, exclusão `4699` fora da árvore Microsoft) e `100564` (nível `12`, correlação de tarefa efêmera criada e excluída em `< 60 s`).
6. **Cenário 06 (`T1048` / `T1048.003` — Exfiltração por protocolo alternativo):**
   - **Rede (`WEB01`, Suricata `8.0.3` `http`/`alert`) e Endpoint (`WIN11-CLI01`, Sysmon IDs `3` e `22`):** regras heurísticas `100570` (nível `8`, HTTP `POST`/`PUT` para IP literal via CLI/script sobre `86602`), `100571` (nível `10`, elevação de assinaturas ET Open de exfiltração sobre `86601`), `100572` (nível `8`, conexão TCP de saída em porta web/alternativa herdando de `61605, 92101`), `100573` (nível `8`, subdomínio hexadecimal longo `16+` chars no Sysmon ID `22` sobre `61650`) e `100574` (nível `12`, correlação de rajada `5+` consultas DNS distintas em `60 s` pelo mesmo processo).

---

## Arquivos

| Arquivo | Onde instalar | Função |
|---|---|---|
| [`../../configs/wazuh/agent-localfile-pfirewall.xml`](../../configs/wazuh/agent-localfile-pfirewall.xml) | `C:\Program Files (x86)\ossec-agent\ossec.conf` (`DC01` e `WIN11-CLI01`) | Instrui o agente Windows a coletar o `pfirewall.log` (`syslog`) |
| [`../../configs/wazuh/agent-localfile-suricata.xml`](../../configs/wazuh/agent-localfile-suricata.xml) | `/var/ossec/etc/ossec.conf` (`WEB01`) | Instrui o agente Linux a coletar `/var/log/suricata/eve.json` (`json`) |
| [`../../configs/wazuh/agent-localfile-taskscheduler.xml`](../../configs/wazuh/agent-localfile-taskscheduler.xml) | `C:\Program Files (x86)\ossec-agent\ossec.conf` (`DC01` e `WIN11-CLI01`) | Coleta filtrada por XPath de `Microsoft-Windows-TaskScheduler/Operational` (`106`, `140`, `141`, `142`) |
| [`windows-firewall_rules.xml`](windows-firewall_rules.xml) | `/var/ossec/etc/rules/windows-firewall_rules.xml` (`SIEM01`) | Regras `100509` (`DROP TCP`, `no_log`) e `100510` (nível 10, `T1046`, `ignore="60"`) sobre regra nativa `4101` |
| [`tuning_fp_rules.xml`](tuning_fp_rules.xml) | `/var/ossec/etc/rules/tuning_fp_rules.xml` (`SIEM01`) | Regras cirúrgicas **`100580`–`100587`** (`level="0"`) para supressão de FPs da Fase 4 (`-45,5%` nos alertas nível >= 6) |
| [`suricata_custom_rules.xml`](suricata_custom_rules.xml) | `/var/ossec/etc/rules/suricata_custom_rules.xml` (`SIEM01`) | Regras `100519` (nível 5, `ET SCAN`), `100520` (nível 10, `T1046`) e **`100521`** (nível 8, `T1110`/`T1110.001`) sobre regra nativa `86601` |
| [`t1110_brute_force_rules.xml`](t1110_brute_force_rules.xml) | `/var/ossec/etc/rules/t1110_brute_force_rules.xml` (`SIEM01`) | Regras **`100530`** (nível 8, OpenSSH `9.8+` `PerSourcePenalties`) e **`100531`** (nível 10, análise heurística de *Password Spraying* Windows `T1110.003`) |
| [`t1558_kerberoasting_rules.xml`](t1558_kerberoasting_rules.xml) | `/var/ossec/etc/rules/t1558_kerberoasting_rules.xml` (`SIEM01`) | Regras **`100540`** (nível 10, TGS RC4 `0x17` contra conta de serviço) e **`100541`** (nível 12, correlação `3+` em `120 s`), MITRE `T1558`/`T1558.003` |
| [`t1550_pth_lateral_rules.xml`](t1550_pth_lateral_rules.xml) | `/var/ossec/etc/rules/t1550_pth_lateral_rules.xml` (`SIEM01`) | Regras **`100550`** (nível 8, logon NTLM tipo 3), **`100551`** (nível 10, acesso remoto `ADMIN$`/`C$`), **`100552`** (nível 12, serviço lateral `7045`) e **`100553`** (nível 12, correlação `3+` em `180 s`), MITRE `T1550.002`/`T1021.002`/`T1569.002` |
| [`t1053_scheduled_task_rules.xml`](t1053_scheduled_task_rules.xml) | `/var/ossec/etc/rules/t1053_scheduled_task_rules.xml` (`SIEM01`) | Regras **`100560`** (nível 8, `4698` não nativa), **`100561`** (nível 10, `taskContent` suspeito), **`100562`** (nível 8, Sysmon `schtasks.exe`), **`100563`** (nível 8, exclusão `4699`) e **`100564`** (nível 12, tarefa efêmera `< 60 s`), MITRE `T1053.005`/`T1059`/`T1021`/`T1070` |
| [`t1048_exfiltration_rules.xml`](t1048_exfiltration_rules.xml) | `/var/ossec/etc/rules/t1048_exfiltration_rules.xml` (`SIEM01`) | Regras **`100570`** (nível 8, Suricata `http` `POST`/`PUT` p/ IP direto), **`100571`** (nível 10, elevação `ET HUNTING`/`ET INFO` exfil), **`100572`** (nível 8, Sysmon ID `3` herdando de `61605, 92101`), **`100573`** (nível 8, Sysmon ID `22` hex longo) e **`100574`** (nível 12, rajada DNS `5+` em `60 s`), MITRE `T1048`/`T1048.003`/`T1059.001` |
| [`amostra-pfirewall.log`](amostra-pfirewall.log) | Uso local no `wazuh-logtest` (`SIEM01`) | Linhas de teste para validar decoder `windows-firewall` e disparo da `100510` |
| [`amostra-suricata-eve.json`](amostra-suricata-eve.json) | Uso local no `wazuh-logtest` (`SIEM01`) | 3 alertas reais `ET SCAN` para validar disparo de `100519` e `100520` |
| [`amostra-suricata-t1110.json`](amostra-suricata-t1110.json) | Uso local no `wazuh-logtest` (`SIEM01`) | Alerta real `sid:2006546` (`Likely BruteForce Attack`) para validar `100521` |
| [`amostra-openssh-penalty.log`](amostra-openssh-penalty.log) | Uso local no `wazuh-logtest` (`SIEM01`) | Linhas reais do OpenSSH `9.8+` (`srclimit_penalise` / `drop connection`) para validar `100530` |

---

## 1. Camada Endpoint — Windows Firewall (`100510`)

### Por que não existe decoder customizado
Durante a validação com `/var/ossec/bin/wazuh-logtest`, foi confirmado que o Wazuh **já possui decoder nativo** para o `pfirewall.log`:
- **Decoder pai:** `windows-date-format` · **Decoder filho:** `windows-firewall`
- **Regra nativa associada a descartes (`DROP`):** `4101` (`"Firewall drop event"`, nível 5, em `0900-firewall_rules.xml`)

A regra `4101` possui `<options>no_log</options>` (não grava alerta individual em `alerts.json`), mas continua sendo processada em memória e serve de gatilho (`<if_matched_sid>4101</if_matched_sid>`) para a regra heurística `100510`.

### Configuração nos agentes Windows (`DC01` e `WIN11-CLI01`)
1. Garantir que a GPO `GPO-SOC-Firewall-Log` esteja aplicada e que o diretório `C:\Windows\System32\LogFiles\Firewall\` exista (no `DC01` foi necessário criar a pasta manualmente).
2. Validar a política efetiva no PowerShell (como Administrador):
   ```powershell
   Get-NetFirewallProfile -PolicyStore ActiveStore |
     Select-Object Name, Enabled, LogAllowed, LogBlocked, LogMaxSizeKilobytes
   ```
3. Adicionar o bloco `<localfile>` de [`configs/wazuh/agent-localfile-pfirewall.xml`](../../configs/wazuh/agent-localfile-pfirewall.xml) dentro de `<ossec_config>` em `C:\Program Files (x86)\ossec-agent\ossec.conf`.
4. Reiniciar o agente (no lab, `net stop`/`net start` funcionou quando `Restart-Service` falhou):
   ```powershell
   net stop WazuhSvc
   net start WazuhSvc
   Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30 | Select-String "pfirewall|firewall"
   ```

---

## 2. Camada Rede — Suricata IDS (`100519` e `100520`)

### Por que existem duas regras (`100519` + `100520`)
No ruleset nativo (`0475-suricata_rules.xml`), qualquer alerta JSON do Suricata cai na regra **`86601`** (nível `3`, sem mapeamento MITRE):
- **`100519` (nível 5, `T1046`):** filtra alertas `86601` cuja assinatura (`alert.signature`) comece com `^ET SCAN`.
- **`100520` (nível 10, `T1046`):** aplica **análise heurística** correlacionando **3 ou mais `100519`** em **60 segundos** com `<same_field>src_ip</same_field>`, `<same_field>dest_ip</same_field>` e `<different_field>dest_port</different_field>`.

### Pré-requisitos importantes na `WEB01` (`/etc/suricata/suricata.yaml`)
- Definir `HOME_NET: "[10.10.10.0/24]"` e **`EXTERNAL_NET: "any"`** (necessário para detectar varreduras internas em cenário *assumed breach*).
- Apontar `af-packet` para a interface da `VMnet2` (`ens33`).
- **Desabilitar `- flow` e `- stats:` dentro da seção `eve-log`** do `suricata.yaml` para evitar *queue overflow* do agente Wazuh (`202`/`203`) durante scans massivos de 65.535 portas.
- Adicionar o bloco `<localfile>` de [`configs/wazuh/agent-localfile-suricata.xml`](../../configs/wazuh/agent-localfile-suricata.xml) no final de `/var/ossec/etc/ossec.conf` (apenas antes do último `</ossec_config>`) e reiniciar o `wazuh-agent`.

---

## 3. Cenário 02 — Força Bruta e Password Spraying (`100521`, `100530` e `100531`)

- **`100521` (em `suricata_custom_rules.xml`, nível `8`, `T1110`/`T1110.001`):** especializa a `100519` com `<field name="alert.signature" type="pcre2">(?i)brute\s*force</field>` para que assinaturas como `ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack` (`sid:2006546`) não fiquem subnotificadas como varredura `T1046` nível `5`.
- **`100530` (em `t1110_brute_force_rules.xml`, nível `8`, `T1110`/`T1110.001`):** filha da regra `5700` (decoder `sshd`), alerta quando o OpenSSH `9.8+` ativa `PerSourcePenalties` (`srclimit_penalise:` ou `penalty: failed authentication`), linhas que no ruleset padrão do Wazuh `4.14.10` caíam na regra `1002` (nível `2`) e eram descartadas silenciosamente.
- **`100531` (em `t1110_brute_force_rules.xml`, nível `10`, `T1110`/`T1110.003`):** aplica **análise heurística** sobre a regra nativa `60122` (`Event ID 4625`) correlacionando **`3` ou mais contas distintas** (`<different_field>win.eventdata.targetUserName</different_field>`) a partir do **mesmo IP** (`<same_field>win.eventdata.ipAddress</same_field>`) em `300` segundos — fechando a lacuna da regra nativa `60204`, que exige `8` falhas em `240` segundos.

---

## 4. Cenário 03 — Kerberoasting (`100540` e `100541`)

### Por que herdar de `<if_sid>60106, 92651</if_sid>`
No ruleset nativo do Wazuh `4.14.10`, o Event ID `4769` casa primeiro com `60106` (nível `3`, *Windows Logon Success*). Entretanto, em `0840-win_event_channel.xml`, a regra **`92651`** (`level="0"`) captura qualquer evento filho de `60106` cujo `win.eventdata.ipAddress` contenha um IPv4 diferente de `127.0.0.1` — sem restringir `eventID=4624`. Como o `4769` remoto chega com `::ffff:<IP>`, a `92651` silencia completamente o evento. Herdar de `60106, 92651` garante cobertura tanto para requisições remotas quanto locais (`::1`).

- **`100540` (em `t1558_kerberoasting_rules.xml`, nível `10`, `T1558`/`T1558.003`):** exige `win.system.eventID = ^4769$`, `win.eventdata.ticketEncryptionType = ^0x17$` (RC4-HMAC) e `win.eventdata.status = ^0x0$`, excluindo com `negate="yes"` contas de máquina terminadas em `$` e `krbtgt` em `serviceName` e contas de máquina (`$`) em `targetUserName`.
- **`100541` (em `t1558_kerberoasting_rules.xml`, nível `12`, `T1558`/`T1558.003`):** correlação heurística (`frequency="3"`, `timeframe="120"`) sobre `100540` com `<same_field>win.eventdata.targetUserName</same_field>` e `<same_field>win.eventdata.ipAddress</same_field>`.

---

## 5. Cenário 04 — Pass-the-Hash e Movimentação Lateral SMB (`100550`–`100553`)

### Pré-requisitos de GPO nos hosts Windows (`DC01` e `WIN11-CLI01`)
Na `GPO-SOC-Auditoria-Avancada`, configurar explicitamente **ambas** as subcategorias em *Advanced Audit Policy Configuration* (para evitar que a política avançada sobrescreva a política legada):
- `Logon/Logoff → Audit Logon`: **Success and Failure** (`Event ID 4624/4625`)
- `Object Access → Audit File Share`: **Success and Failure** (`Event ID 5140`, mantendo `Detailed File Share` `5145` desabilitado para evitar explosão de volume)

### Regras em `t1550_pth_lateral_rules.xml`
- **`100550` (nível `8`, `T1550.002`/`T1078.002`):** filha da `92652` (`Event ID 4624`), exige `logonType = ^3$` e `logonProcessName = ^NtLmSsp`, exclui contas `$` e sessões anônimas em inglês/português (`ANONYMOUS LOGON`/`LOGON ANÔNIMO`) e corrige o bug da descrição nativa usando `targetDomainName`.
- **`100551` (nível `10`, `T1021.002`):** filha de `<if_sid>60103, 67017</if_sid>` (`Event ID 5140`), exige `shareName` casando `(?i)\\(ADMIN|C)\$$` (barra invertida ancorada para não casar `IPC$`, `SYSVOL` ou `NETLOGON`), excluindo contas `$`, anônimas e loopback.
- **`100552` (nível `12`, `T1021.002`/`T1569.002`):** filha da `61138` (`Event ID 7045`), detecta `imagePath` invocando shell (`%COMSPEC%`, `cmd.exe`, `\bcmd\s+/`, `powershell`, `pwsh`), shares `ADMIN$`/`C$` ou scripts `.bat` em `%SYSTEMROOT%`.
- **`100553` (nível `12`, `T1550.002`/`T1021.002`):** correlação heurística (`frequency="3"`, `timeframe="180"`) sobre `100550` com `<same_field>win.eventdata.targetUserName</same_field>` e `<same_field>win.eventdata.ipAddress</same_field>`.

---

## 6. Cenário 05 — Persistência e Execução via Tarefa Agendada (`100560`–`100564`)

### Pré-requisitos de GPO e coleta nos hosts Windows (`DC01` e `WIN11-CLI01`)
1. Na `GPO-SOC-Auditoria-Avancada`, manter **`Object Access → Audit Other Object Access Events` (Success and Failure)** dentro de *Advanced Audit Policy Configuration* (junto com `Audit Logon` e `Audit File Share`), gerando os Event IDs `4698` (criação) e `4699` (exclusão).
2. Adicionar o bloco `<localfile>` de [`configs/wazuh/agent-localfile-taskscheduler.xml`](../../configs/wazuh/agent-localfile-taskscheduler.xml) em `C:\Program Files (x86)\ossec-agent\ossec.conf` para coletar `Microsoft-Windows-TaskScheduler/Operational` com filtro XPath restrito a `EventID=106 or EventID=140 or EventID=141 or EventID=142`, evitando ingestão de milhares de eventos rotineiros (`100`/`102`/`200`/`201`), e reiniciar o `WazuhSvc`.

### Regras em `t1053_scheduled_task_rules.xml`
- **`100560` (nível `8`, `T1053`/`T1053.005`):** filha da `60228` (`Event ID 4698`), exclui a árvore nativa `(?i)^\\+Microsoft\\+(Windows|Edge|Office)\\+` (evitando FPs em tarefas legítimas como `SilentCleanup`), enriquece a descrição com autor e `taskName` e adiciona o grupo `t1053_task_created`.
- **`100561` (nível `10`, `T1053`/`T1053.005`/`T1059`):** especializa `100560` quando `win.eventdata.taskContent` invoca interpretadores/LOLBins (`cmd.exe`, `powershell`, `pwsh`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `certutil`) ou caminhos suspeitos (`\Temp\`, `\Users\Public\`, `\AppData\`, `ADMIN$`). Cobre igualmente `schtasks.exe`, PowerShell `Register-ScheduledTask` e RPC remoto (`impacket-atexec`).
- **`100562` (nível `8`, `T1053`/`T1053.005`):** filha de `sysmon_event1`, detecta `schtasks.exe` com `/create` ou `/change` (`-create`/`-change`), fechando a ausência de regras nativas para `schtasks.exe` no Wazuh `4.14.10`.
- **`100563` (nível `8`, `T1053`/`T1053.005`/`T1070`):** filha da `60103`, captura `Event ID 4699` (exclusão fora da árvore nativa Microsoft), fechando a lacuna onde `4699` morria silenciosamente em nível `0`.
- **`100564` (nível `12`, `T1053`/`T1053.005`/`T1021`/`T1070`, `timeframe="60"`):** correlação heurística sobre `100563` com `<if_matched_group>t1053_task_created</if_matched_group>` e `<same_field>win.eventdata.taskName</same_field>`, escalando quando a mesma tarefa é criada (`4698`) e excluída (`4699`) em menos de `60 s` (assinatura comportamental de `atexec`, sem depender de `rpcCallClientLocality`, que retornou `"0"` mesmo na execução remota).

---

## 7. Cenário 06 — Exfiltração por Protocolo Alternativo (`100570`–`100574`)

### Por que herdar de `<if_sid>61605, 92101</if_sid>` na `100572`
No ruleset padrão do Wazuh `4.14.10`, conexões TCP de `powershell.exe` no Sysmon Event ID `3` (`61605`) são capturadas pela regra nativa **`92101`** (`0810-sysmon_id_3.xml`, **`level="0"`**), que só escala nas portas `135`, `389` e `5985` — silenciando conexões de saída em portas web/alternativas (`8080`, `443`, etc.). Herdar explicitamente de `<if_sid>61605, 92101</if_sid>` garante cobertura para `powershell.exe`, `curl.exe`, `certutil.exe` e `bitsadmin.exe`.

### Regras em `t1048_exfiltration_rules.xml`
- **`100570` (nível `8`, `T1048`/`T1048.003`):** filha da `86602` (Suricata `event_type: "http"`, `level="0"`), alerta `POST`/`PUT` direcionado a IP literal (`^\d{1,3}(\.\d{1,3}){3}$`) por `PowerShell`, `curl/`, `Wget/`, `python-`, `BITS`, `CertUtil` ou `Go-http-client`.
- **`100571` (nível `10`, `T1048`/`T1048.003`):** filha da `86601` (Suricata `event_type: "alert"`), eleva assinaturas ET Open explícitas de exfiltração e transferência para IP direto (`file exfiltration`, `Dotted Quad Host ZIP`, `curl User-Agent to Dotted Quad`) de nível `3` sem MITRE para nível `10`.
- **`100572` (nível `8`, `T1048`/`T1048.003`/`T1059.001`):** filha de `<if_sid>61605, 92101</if_sid>` (Sysmon ID `3`), alerta conexões TCP de saída (`initiated=true`) de interpretadores/CLI em portas web ou alternativas (`80`, `443`, `8000`, `8080`, `8443`, `8888`, `9000`, `9001`, `4444`), excluindo loopback.
- **`100573` (nível `8`, `T1048`/`T1048.003`):** filha da `61650` (Sysmon ID `22`, `level="0"`), detecta consultas DNS com primeiro rótulo hexadecimal longo (`16+` caracteres `[0-9a-f]`), excluindo `_msdcs`, `.arpa`, `windowsupdate.com`, `microsoft.com` e `msftconnecttest.com`.
- **`100574` (nível `12`, `T1048`/`T1048.003`, `frequency="5"`, `timeframe="60"`):** correlação heurística sobre `100573` com `<same_field>win.eventdata.image</same_field>` e `<different_field>win.eventdata.queryName</different_field>`, escalando quando o mesmo processo dispara `5+` consultas DNS codificadas distintas em `60 s`.

---

## 8. Instalação no manager (`SIEM01`)

```bash
sudo cp windows-firewall_rules.xml suricata_custom_rules.xml t1110_brute_force_rules.xml t1558_kerberoasting_rules.xml t1550_pth_lateral_rules.xml t1053_scheduled_task_rules.xml t1048_exfiltration_rules.xml tuning_fp_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/windows-firewall_rules.xml /var/ossec/etc/rules/suricata_custom_rules.xml /var/ossec/etc/rules/t1110_brute_force_rules.xml /var/ossec/etc/rules/t1558_kerberoasting_rules.xml /var/ossec/etc/rules/t1550_pth_lateral_rules.xml /var/ossec/etc/rules/t1053_scheduled_task_rules.xml /var/ossec/etc/rules/t1048_exfiltration_rules.xml /var/ossec/etc/rules/tuning_fp_rules.xml
sudo chmod 660 /var/ossec/etc/rules/windows-firewall_rules.xml /var/ossec/etc/rules/suricata_custom_rules.xml /var/ossec/etc/rules/t1110_brute_force_rules.xml /var/ossec/etc/rules/t1558_kerberoasting_rules.xml /var/ossec/etc/rules/t1550_pth_lateral_rules.xml /var/ossec/etc/rules/t1053_scheduled_task_rules.xml /var/ossec/etc/rules/t1048_exfiltration_rules.xml /var/ossec/etc/rules/tuning_fp_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

---

## 9. Validação no `wazuh-logtest` e ao vivo

### Testando a regra `100510` (`pfirewall.log`)
```bash
sudo /var/ossec/bin/wazuh-logtest < amostra-pfirewall.log
```
As linhas `DROP TCP` casam com o decoder nativo `windows-firewall` (`4101`) e, ao atingir **3 portas de destino distintas** (`different_dstport`) em 120 s, disparam a **`100510`** (nível 10, `T1046`).

### Testando as regras `100519` e `100520` (Suricata `eve.json` — `T1046`)
```bash
sudo /var/ossec/bin/wazuh-logtest < amostra-suricata-eve.json
```
As duas primeiras linhas JSON (`3306` e `5801`) disparam **`100519`** (nível 5, `T1046`), e a terceira linha (`1433`) dispara **`100520`** (nível 10, `frequency="3"`, `T1046`).

### Testando as regras `100521` e `100530` (`T1110`)
```bash
sudo /var/ossec/bin/wazuh-logtest < amostra-suricata-t1110.json
sudo /var/ossec/bin/wazuh-logtest < amostra-openssh-penalty.log
```
- `amostra-suricata-t1110.json` dispara **`100521`** (nível `8`, `T1110`, `T1110.001`).
- `amostra-openssh-penalty.log` dispara **`100530`** (nível `8`, `T1110`, `T1110.001`) nas duas linhas do OpenSSH `9.8+`.
- **`100531`** (`windows_eventchannel`): validada ao vivo no `DC01` com uma única onda de 3 contas distintas (`ana.silva`, `bruno.costa`, `carla.souza`), disparando nível `10` (`T1110,T1110.003`) em **30 ms** sem disparo da `60204`.

### Validando `100540` e `100541` (`T1558.003`)
- **`100540` e `100541`** (`windows_eventchannel`): validadas ao vivo no `DC01` em 4 execuções contra `svc.backup` (`MSSQLSvc/dc01.soclab.local:1433`, `0x17` RC4), gerando `3` × `100540` (nível `10`) e `1` × `100541` (nível `12` na 3ª ocorrência dentro de 120 s), com latência ponta a ponta de **`860 ms`** e `0` falsos positivos sobre `DC01$` / `krbtgt` (`0x12`).

### Validando `100550`–`100553` (`T1550.002` / `T1021.002`)
- **`100550`–`100553`** (`windows_eventchannel`): validadas ao vivo na Rodada 2b (`WIN11-CLI01` e `DC01`, conta `SOCLAB\bruno.costa` a partir de `10.10.10.66`), gerando `3` × `100550` (nível `8`, latência `922–1.028 ms`, ignorando `LOGON ANÔNIMO`), `15` × `100551` (nível `10`, `10`× `C$` + `5`× `ADMIN$`, **`0`× `IPC$`**), `3` × `100552` (nível `12`, serviço `SRJiQsHJ`, latência `959–988 ms`) e `1` × `100553` (nível `12`, correlação `3+` logons NTLM em `180 s`, latência `1.044 ms`), com **`0` falsos positivos**.

### Validando `100560`–`100564` (`T1053.005`)
- **`100560`–`100564`** (`windows_eventchannel`): validadas ao vivo na Rodada 2 (`WIN11-CLI01`, `2026-12-10`), gerando `1` × `100560` (nível `8`, `SOCLab-Task-Benign`, `1.002 ms`), `3` × `100561` (nível `10`, `SOCLab-Task-CLI` em `1.007 ms`, `SOCLab-Task-PS` via PowerShell em `1.090 ms` e `\AEjONKVI` remota via `impacket-atexec` em `1.056 ms`), `2` × `100562` (nível `8`, Sysmon `schtasks.exe /create` em `1.075–1.206 ms`, `0`× no PowerShell), `1` × `100564` (nível `12`, tarefa efêmera `\AEjONKVI` criada e excluída em `28,7 ms` no Windows, alerta em `1.075 ms`) e `3` × `100563` (nível `8`, limpeza pós-`60 s` com `0`× `100564`), totalizando **`0` falsos positivos**.

### Validando `100570`–`100574` (`T1048` / `T1048.003`)
- **`100570`–`100574`** (Suricata `WEB01` + Sysmon `WIN11-CLI01`): validadas ao vivo na Rodada 2 (`2026-12-14`, usando domínios `.r2.*` para provar independência de palavra-chave), gerando **`22` alertas** e **`0` falsos positivos**: `2` × `100570` (nível `8`, HTTP `POST` para IP direto via PowerShell e `curl`, latência **`599 ms`**), `4` × `100571` (nível `10`, assinaturas ET Open de exfiltração, **`592 ms`**), `1` × `100572` (nível `8`, Sysmon ID `3` `powershell.exe → 10.10.10.66:8080`, **`1.963 ms`**), `12` × `100573` (nível `8`, Sysmon ID `22` subdomínios hexadecimais, **`1.970 ms`**) e `3` × `100574` (nível `12`, correlação de rajada DNS `5+` em `60 s`, **`1.986 ms`**).

---

## 10. Tuning e redução de falsos positivos (Fase 4 — Concluída)

Todos os casos catalogados nas Fases 2–3, somados aos FPs descobertos no levantamento histórico completo de `33.565` alertas no `SIEM01`, foram tratados de forma cirúrgica (sem desabilitar regras pai) e validados no `wazuh-logtest` e ao vivo (ver relatório completo em [`docs/fase-4-tuning-fp.md`](../../docs/fase-4-tuning-fp.md)):

- **`100509` + `100510` (`windows-firewall_rules.xml`):** adicionada a regra intermediária `100509` (`level="5"`, `<options>no_log</options>`, `<protocol>TCP</protocol>`) e `ignore="60"` na `100510`, eliminando `29/29` FPs `UDP` vindos do `DC01` (`80,6%` dos disparos históricos da regra) e segurando alertas duplicados na mesma janela de varredura.
- **`100580`–`100587` (`tuning_fp_rules.xml`, todas `level="0"`):**
  - `100580` (`86601`): `ET INFO Spotify P2P Client` (`sid:2027397`, `10.10.10.1 → 10.10.10.255:57621` — `112` FPs).
  - `100581` (`100519`): `ET SCAN Potential SSH Scan` (`sid:2001219`/`2003068`, `10.10.10.1 → :22` — `11` FPs; `10.10.10.66` segue alertando).
  - `100582` (`92201, 92205, 92213`): `powershell.exe` criando `__PSScriptPolicyTest_*.ps1` (`752` FPs níveis `9` e `15`; outros `.ps1` seguem alertando nível `15`).
  - `100583` (`92213`): `cleanmgr.exe` (`SilentCleanup`) extraindo `.dll` do DISM em `AppData\Local\Temp\<GUID>\` (`270` FPs nível `15`).
  - `100584` (`92217`): `MpCmdRun.exe` gravando `mpam-*.exe`/`UpdatePlatform.exe` (`261` FPs nível `6`).
  - `100585` (`92066`): módulo SCA do agente Wazuh (`SysWOW64\powershell.exe → SecEdit.exe /export /cfg C:\Windows\TEMP[/\](secpol.cfg|secexport)` — `528` FPs nível `4`).
  - `100586` (`61640`): `svchost.exe → explorer.exe` com `/NoUACCheck` ou `/factory,{<GUID>} -Embedding` (`45` FPs nível `12`).
  - `100587` (`510`): `rootcheck` acusando os `10` binários Rust `uutils-coreutils` (`/usr/lib/cargo/bin/coreutils/*`) no Ubuntu `26.04` (`1.140` FPs nível `7`).
- **Resultado consolidado:** redução de **`-45,5%`** nos alertas de nível >= 6 (`5.484 → 2.987`) e **`0` regressões** nos testes ao vivo (`KALI01` `nmap` → `5× 100519 + 1× 100520`; `DC01` `soclab-regressao-fase4.ps1` → `1× 92213` nível `15`).
