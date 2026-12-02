# Detecções customizadas no Wazuh — Cenário 01 (`T1046`)

Artefatos desenvolvidos e validados no **SOC Home Lab** para o cenário **01 — `T1046` (Network Service Discovery)** usando **análise heurística** em duas camadas complementares:
1. **Endpoints Windows (`DC01` e `WIN11-CLI01`):** regra `100510` sobre `pfirewall.log` (Rodada 2/2b).
2. **Sensor de rede Linux (`WEB01` com Suricata `8.0.3`):** regras `100519` e `100520` sobre `/var/log/suricata/eve.json` (Rodada 3/3b).

---

## Arquivos

| Arquivo | Onde instalar | Função |
|---|---|---|
| [`../../configs/wazuh/agent-localfile-pfirewall.xml`](../../configs/wazuh/agent-localfile-pfirewall.xml) | `C:\Program Files (x86)\ossec-agent\ossec.conf` (`DC01` e `WIN11-CLI01`) | Instrui o agente Windows a coletar o `pfirewall.log` (`syslog`) |
| [`../../configs/wazuh/agent-localfile-suricata.xml`](../../configs/wazuh/agent-localfile-suricata.xml) | `/var/ossec/etc/ossec.conf` (`WEB01`) | Instrui o agente Linux a coletar `/var/log/suricata/eve.json` (`json`) |
| [`windows-firewall_rules.xml`](windows-firewall_rules.xml) | `/var/ossec/etc/rules/windows-firewall_rules.xml` (`SIEM01`) | Regra heurística `100510` (nível 10, MITRE `T1046`) sobre regra nativa `4101` |
| [`suricata_custom_rules.xml`](suricata_custom_rules.xml) | `/var/ossec/etc/rules/suricata_custom_rules.xml` (`SIEM01`) | Regras `100519` (nível 5, `ET SCAN`) e `100520` (nível 10, correlação heurística `T1046`) sobre regra nativa `86601` |
| [`amostra-pfirewall.log`](amostra-pfirewall.log) | Uso local no `wazuh-logtest` (`SIEM01`) | Linhas de teste para validar decoder `windows-firewall` e disparo da `100510` |
| [`amostra-suricata-eve.json`](amostra-suricata-eve.json) | Uso local no `wazuh-logtest` (`SIEM01`) | 3 alertas reais `ET SCAN` para validar disparo de `100519` e `100520` |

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

## 3. Instalação no manager (`SIEM01`)

```bash
sudo cp windows-firewall_rules.xml suricata_custom_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/windows-firewall_rules.xml /var/ossec/etc/rules/suricata_custom_rules.xml
sudo chmod 660 /var/ossec/etc/rules/windows-firewall_rules.xml /var/ossec/etc/rules/suricata_custom_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

---

## 4. Validação no `wazuh-logtest`

### Testando a regra `100510` (`pfirewall.log`)
```bash
sudo /var/ossec/bin/wazuh-logtest < amostra-pfirewall.log
```
As linhas `DROP TCP` casam com o decoder nativo `windows-firewall` (`4101`) e, ao atingir **3 portas de destino distintas** (`different_dstport`) em 120 s, disparam a **`100510`** (nível 10, `T1046`).

### Testando as regras `100519` e `100520` (Suricata `eve.json`)
```bash
sudo /var/ossec/bin/wazuh-logtest < amostra-suricata-eve.json
```
As duas primeiras linhas JSON (`3306` e `5801`) disparam **`100519`** (nível 5, `T1046`), e a terceira linha (`1433`) dispara **`100520`** (nível 10, `frequency="3"`, `T1046`).

---

## 5. Notas de calibração e tuning (Fase 4)

- **`100510` (`pfirewall.log`):** o limiar baixo (`frequency="3"`, `timeframe="120"`) foi necessário porque o firewall do Windows registrou apenas `8` linhas `DROP` no `DC01` e `18` no `WIN11-CLI01` frente a ~65 mil portas filtradas; a regra foi mantida sem `ignore="60"` para preservar a duplicata observada no `WIN11-CLI01` como caso de tuning.
- **`100519`/`100520` (Suricata):** durante a operação do lab foram observados dois ruídos benignos relevantes para tuning na Fase 4:
  1. `ET INFO Spotify P2P Client` (`sid: 2027397`): broadcast do host Windows (`10.10.10.1 → 10.10.10.255:57621`).
  2. `ET SCAN Potential SSH Scan` (`100519`): acesso SSH administrativo do host (`10.10.10.1 → 10.10.10.66:22`).
