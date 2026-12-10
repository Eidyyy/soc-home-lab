# Detecções customizadas no Wazuh (`T1046`, `T1110`, `T1558.003` e `T1550.002` / `T1021.002`)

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

---

## Arquivos

| Arquivo | Onde instalar | Função |
|---|---|---|
| [`../../configs/wazuh/agent-localfile-pfirewall.xml`](../../configs/wazuh/agent-localfile-pfirewall.xml) | `C:\Program Files (x86)\ossec-agent\ossec.conf` (`DC01` e `WIN11-CLI01`) | Instrui o agente Windows a coletar o `pfirewall.log` (`syslog`) |
| [`../../configs/wazuh/agent-localfile-suricata.xml`](../../configs/wazuh/agent-localfile-suricata.xml) | `/var/ossec/etc/ossec.conf` (`WEB01`) | Instrui o agente Linux a coletar `/var/log/suricata/eve.json` (`json`) |
| [`windows-firewall_rules.xml`](windows-firewall_rules.xml) | `/var/ossec/etc/rules/windows-firewall_rules.xml` (`SIEM01`) | Regra heurística `100510` (nível 10, MITRE `T1046`) sobre regra nativa `4101` |
| [`suricata_custom_rules.xml`](suricata_custom_rules.xml) | `/var/ossec/etc/rules/suricata_custom_rules.xml` (`SIEM01`) | Regras `100519` (nível 5, `ET SCAN`), `100520` (nível 10, `T1046`) e **`100521`** (nível 8, `T1110`/`T1110.001`) sobre regra nativa `86601` |
| [`t1110_brute_force_rules.xml`](t1110_brute_force_rules.xml) | `/var/ossec/etc/rules/t1110_brute_force_rules.xml` (`SIEM01`) | Regras **`100530`** (nível 8, OpenSSH `9.8+` `PerSourcePenalties`) e **`100531`** (nível 10, análise heurística de *Password Spraying* Windows `T1110.003`) |
| [`t1558_kerberoasting_rules.xml`](t1558_kerberoasting_rules.xml) | `/var/ossec/etc/rules/t1558_kerberoasting_rules.xml` (`SIEM01`) | Regras **`100540`** (nível 10, TGS RC4 `0x17` contra conta de serviço) e **`100541`** (nível 12, correlação `3+` em `120 s`), MITRE `T1558`/`T1558.003` |
| [`t1550_pth_lateral_rules.xml`](t1550_pth_lateral_rules.xml) | `/var/ossec/etc/rules/t1550_pth_lateral_rules.xml` (`SIEM01`) | Regras **`100550`** (nível 8, logon NTLM tipo 3), **`100551`** (nível 10, acesso remoto `ADMIN$`/`C$`), **`100552`** (nível 12, serviço lateral `7045`) e **`100553`** (nível 12, correlação `3+` em `180 s`), MITRE `T1550.002`/`T1021.002`/`T1569.002` |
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

## 6. Instalação no manager (`SIEM01`)

```bash
sudo cp windows-firewall_rules.xml suricata_custom_rules.xml t1110_brute_force_rules.xml t1558_kerberoasting_rules.xml t1550_pth_lateral_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/windows-firewall_rules.xml /var/ossec/etc/rules/suricata_custom_rules.xml /var/ossec/etc/rules/t1110_brute_force_rules.xml /var/ossec/etc/rules/t1558_kerberoasting_rules.xml /var/ossec/etc/rules/t1550_pth_lateral_rules.xml
sudo chmod 660 /var/ossec/etc/rules/windows-firewall_rules.xml /var/ossec/etc/rules/suricata_custom_rules.xml /var/ossec/etc/rules/t1110_brute_force_rules.xml /var/ossec/etc/rules/t1558_kerberoasting_rules.xml /var/ossec/etc/rules/t1550_pth_lateral_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

---

## 7. Validação no `wazuh-logtest` e ao vivo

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

---

## 8. Notas de calibração e tuning (Fase 4)

- **`100510` (`pfirewall.log`):** o limiar baixo (`frequency="3"`, `timeframe="120"`) foi necessário porque o firewall do Windows registrou apenas `8` linhas `DROP` no `DC01` e `18` no `WIN11-CLI01` frente a ~65 mil portas filtradas; a regra foi mantida sem `ignore="60"` para preservar a duplicata observada no `WIN11-CLI01` como caso de tuning.
- **`100519`/`100520` (Suricata):** durante a operação do lab foram observados dois ruídos benignos relevantes para tuning na Fase 4:
  1. `ET INFO Spotify P2P Client` (`sid: 2027397`): broadcast do host Windows (`10.10.10.1 → 10.10.10.255:57621`).
  2. `ET SCAN Potential SSH Scan` (`100519`): acesso SSH administrativo do host (`10.10.10.1 → 10.10.10.66:22`).
- **Sysmon Windows (`92213`/`92217`) observados no Cenário 02 (`DC01`):**
  1. `92213` (nível `15`): `powershell.exe` criando `__PSScriptPolicyTest_*.ps1` em `AppData\Local\Temp` (checagem nativa de AppLocker/WDAC) e `cleanmgr.exe` (`SilentCleanup`) extraindo DLLs do DISM.
  2. `92217` (nível `6`): `MpCmdRun.exe` (Windows Defender) gravando `mpam-*.exe` em `Temp`.
