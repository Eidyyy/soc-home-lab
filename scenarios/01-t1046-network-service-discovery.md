# Cenário 01: Varredura de rede e serviços (`T1046`)

| Campo | Valor |
|---|---|
| Datas das execuções | `2026-11-24` (Rodada 1) · `2026-11-27` (Rodada 2) · `2026-11-30` (Rodada 2b) · `2026-12-01` (Rodada 3) · `2026-12-02` (Rodada 3b) |
| Técnica (MITRE ATT&CK) | `T1046`: Network Service Discovery (Tática: Discovery) |
| Origem | `KALI01` (`10.10.10.66`) |
| Alvos | `DC01` (`10.10.10.10`), `WIN11-CLI01` (`10.10.10.100`) e `WEB01` (`10.10.10.20`) |
| Ferramenta usada | `Nmap 7.99` (TCP SYN scan completo, portas `1`–`65535`) |
| Método de detecção | **Análise heurística** no Wazuh em duas camadas: regra `100510` sobre `pfirewall.log` (endpoints Windows) e regras `100519`/`100520` sobre Suricata `eve.json` (sensor de rede `WEB01`) |
| Severidade avaliada | **Média** (reconhecimento ativo interno; regras de correlação configuradas em nível `10` no Wazuh) |
| Status do cenário | **Concluído** (Rodadas 1, 2, 2b, 3 e 3b validadas) |

---

## 1. Resumo

Foi simulada uma varredura TCP SYN completa (`-p-`) a partir do `KALI01` (`10.10.10.66`) para medir, de forma comparativa, a visibilidade do SOC em três camadas progressivas de telemetria:

1. **Rodada 1 (apenas Sysmon + auditoria Windows em `DC01` e `WIN11-CLI01`):** o ataque passou completamente despercebido — **0 eventos** no Sysmon (Event ID 3) e **0 alertas** no Wazuh.
2. **Rodadas 2 e 2b (Windows Firewall `pfirewall.log` + regra heurística `100510`):** após habilitar o log do firewall via GPO (`GPO-SOC-Firewall-Log`) e criar a regra customizada **`100510`** usando **análise heurística**, o SIEM gerou **7 alertas de nível 10 (`T1046`)** cobrindo ambos os hosts Windows. Contudo, o `pfirewall.log` registrou pouquíssimas linhas `DROP` (8 no `DC01`, 18 no `WIN11-CLI01`) frente às ~65 mil portas filtradas por host, com latência de ~16 s e ~1 min 31 s até o primeiro alerta.
3. **Rodadas 3 e 3b (`WEB01` com Suricata `8.0.3` + tuning do `eve.json` + regras heurísticas `100519`/`100520`):** com o sensor de rede Suricata ativo na `WEB01` (`10.10.10.20`), o mesmo scan contra as 65.535 portas disparou **5 assinaturas `ET SCAN` em 6 segundos** na Rodada 3 — e expôs um problema real de produção: os **66.323 eventos `flow`** gravados no `eve.json` lotaram a fila interna do agente Wazuh (`Agent event queue is full`, regras `202`/`203`) ~60 s após o scan. Após desabilitar `flow` e `stats` no `eve.json` e criar as regras **`100519`** (nível 5) e **`100520`** (nível 10, `T1046`), a **Rodada 3b** validou a detecção em **465 ms de latência** entre o pacote na interface `ens33` e o alerta nível 10 no `SIEM01`, com **0 eventos de fila cheia** (`202`/`203`).

---

## 2. Execução do ataque

Todos os scans foram executados no `KALI01` a partir de `~/evidence/t1046`, registrando o horário do sistema antes e depois com `date -Is` para facilitar a correlação de logs:

```bash
# Rodada 1 (2026-11-24 — telemetria apenas com Sysmon)
date -Is | tee inicio-rodada1.txt
sudo nmap -sS -Pn -T4 -p- -oA rodada1 10.10.10.10 10.10.10.100
date -Is | tee fim-rodada1.txt

# Rodada 2 (2026-11-27 — validação do pfirewall.log) e Rodada 2b (2026-11-30 — validação da regra 100510)
date -Is | tee inicio-rodada2b.txt
sudo nmap -sS -Pn -p- -oA rodada2b 10.10.10.10 10.10.10.100
date -Is | tee fim-rodada2b.txt

# Rodada 3 (2026-12-01 — validação inicial do Suricata na WEB01)
curl -I http://10.10.10.20
date -Is | tee inicio-rodada3.txt
sudo nmap -sS -Pn -p- -oA rodada3 10.10.10.20
date -Is | tee fim-rodada3.txt

# Rodada 3b (2026-12-02 — validação pós-tuning do eve.json e regras 100519/100520)
date -Is | tee inicio-rodada3b.txt
sudo nmap -sS -Pn -p- -oA rodada3b 10.10.10.20
date -Is | tee fim-rodada3b.txt
```

### O que cada flag faz
- `-sS`: **TCP SYN scan** (*half-open*): envia `SYN`; se o alvo responde `SYN/ACK`, a porta está aberta e o Nmap envia `RST` sem concluir o *three-way handshake*.
- `-Pn`: pula a fase de descoberta por *ping* (trata os hosts como ativos mesmo se ICMP estiver bloqueado).
- `-T4`: perfil de temporização agressivo (usado na Rodada 1; omitido nas rodadas seguintes, que rodaram no perfil padrão `-T3`).
- `-p-`: varre todas as **65.535** portas TCP.
- `-oA <prefixo>`: grava a saída nos três formatos (`.nmap`, `.gnmap` e `.xml`).

### Superfície descoberta nos alvos
- **`DC01` (`10.10.10.10`):** **21 portas TCP abertas** (`53/domain`, `88/kerberos-sec`, `135/msrpc`, `139/netbios-ssn`, `389/ldap`, `445/microsoft-ds`, `464/kpasswd5`, `593/http-rpc-epmap`, `636/ldapssl`, `3268/globalcatLDAP`, `3269/globalcatLDAPssl`, `5985/wsman`, `9389/adws` e 8 portas RPC dinâmicas na faixa `49664`–`49700`) e **65.514 portas filtradas** (`no-response`).
- **`WIN11-CLI01` (`10.10.10.100`):** **2 portas TCP abertas** (`135/msrpc` e `5040`) e **65.533 portas filtradas** (`no-response`).
- **`WEB01` (`10.10.10.20`):** **2 portas TCP abertas** (`22/tcp ssh` e `80/tcp http` — Nginx `1.28.3`) e **65.533 portas fechadas** (`reset`). Como o Linux sem firewall descartando pacotes responde `RST` imediatamente, o scan completo terminou em apenas **`11,73 s`** (Rodada 3) e **`9,63 s`** (Rodada 3b), contra ~148 s nos hosts Windows.

Saídas completas do Nmap arquivadas em:
- [`evidence/t1046/rodada1.nmap`](../evidence/t1046/rodada1.nmap)
- [`evidence/t1046/rodada2.nmap`](../evidence/t1046/rodada2.nmap)
- [`evidence/t1046/rodada2b.nmap`](../evidence/t1046/rodada2b.nmap)
- [`evidence/t1046/rodada3.nmap`](../evidence/t1046/rodada3.nmap)
- [`evidence/t1046/rodada3b.nmap`](../evidence/t1046/rodada3b.nmap)

---

## 3. Linha do tempo (UTC-3)

### Rodada 1 — `2026-11-24` (apenas Sysmon)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `11:03:15` | Marcação de início da janela (`date -Is`) | `KALI01` (`inicio-rodada1.txt`) |
| `11:04:27` | Início do `nmap -sS -Pn -T4 -p-` contra `10.10.10.10` e `10.10.10.100` | `KALI01` (`rodada1.nmap`) |
| `11:06:30` | Término do scan (`122,68 s`, 2 hosts ativos) | `KALI01` (`rodada1.nmap`) |
| `11:08:45` | Marcação de fim da janela (`date -Is`) | `KALI01` (`fim-rodada1.txt`) |
| `11:27`–`11:32` | Busca por `10.10.10.66` no Sysmon Event ID 3 (`DC01` e `WIN11-CLI01`) e no Wazuh: **0 resultados** | PowerShell / Wazuh Dashboard |

### Rodada 2 — `2026-11-27` (coleta inicial do `pfirewall.log`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `10:47:38` | Marcação de início (`date -Is`) | `KALI01` (`inicio-rodada2.txt`) |
| `10:48:11` | Início do `nmap -sS -Pn -p-` | `KALI01` (`rodada2.nmap`) |
| `10:49:24`–`10:50:09` | Linhas `DROP TCP` de `10.10.10.66` registradas no `pfirewall.log` do `DC01` (ex.: portas `49667`, `47001`, `49666`, `49665`) | `DC01` (`pfirewall.log`) |
| `10:50:39` | Término do scan (`147,47 s`) | `KALI01` (`rodada2.nmap`) |

### Rodada 2b — `2026-11-30` (validação completa com regra `100510` no Wazuh)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `09:25:21` | Marcação pré-scan (`date -Is`) | `KALI01` (`inicio-rodada2b.txt`) |
| `09:26:04` | Início real do `nmap -sS -Pn -p-` contra `DC01` e `WIN11-CLI01` | `KALI01` (`rodada2b.nmap`) |
| `09:27:35` | **1º alerta da regra `100510`** no `DC01` (~1 min 31 s após início do scan) | `SIEM01` (`ossec-alerts-30.json`) |
| `09:27:42` | Dois eventos `DROP TCP` na porta `49667` do `DC01` (registrados em `previous_output`) | `DC01` (`pfirewall.log`) |
| `09:28:12` | Evento `DROP TCP` na porta `49665` do `DC01` (`full_log` do 7º disparo da `100510`) | `DC01` (`pfirewall.log`) |
| `09:28:26.565` | Dois alertas da regra `100510` no `WIN11-CLI01` (nível 10 — duplicata documentada) | `SIEM01` (Wazuh Dashboard) |
| `09:28:28.321` | Alerta da regra `100510` no `DC01` (`firedtimes: 7`, ~16 s após o `full_log` de `09:28:12`) | `SIEM01` (Wazuh Dashboard / JSON) |
| `09:28:32` | Término real do scan (`147,92 s`) *(nota: `fim-rodada2b.txt` marca `09:34:10` apenas por ter sido executado minutos depois do término)* | `KALI01` (`rodada2b.nmap`) |

### Rodada 3 — `2026-12-01` (Suricata na `WEB01` + diagnóstico de fila cheia)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `14:52:14.571` | Requisição `curl -I http://10.10.10.20` gera `ET HUNTING curl User-Agent to Dotted Quad` (`sid: 2034567`) | `WEB01` (`eve.json`) |
| `14:55:37` | Marcação pré-scan (`date -Is`) | `KALI01` (`inicio-rodada3.txt`) |
| `14:55:47` | Início real do `nmap -sS -Pn -p-` contra `WEB01` (`10.10.10.20`) | `KALI01` (`rodada3.nmap`) |
| `14:55:52.059`–`14:55:58.372` | Suricata dispara **5 alertas `ET SCAN`** em 6 s (`3306`, `5801`, `1433`, `5432`, `1521`) | `WEB01` (`eve.json`) |
| `14:55:53.313`–`14:55:59.279` | Todos os 5 alertas `ET SCAN` chegam no Wazuh via regra nativa **`86601`** (nível 3, sem MITRE `T1046`) | `SIEM01` (Wazuh Dashboard) |
| `14:55:59` | Término real do scan (`11,73 s`; `fim-rodada3.txt` em `14:56:03`) | `KALI01` (`rodada3.nmap`) |
| `14:56:55.377`–`14:57:18.003` | ~60 s após o scan, a expiração de **`66.323` eventos `flow`** no `eve.json` lota o buffer do agente Wazuh: regras **`202`** (nível 7 — *90% full*) e **`203`** (nível 9 — *queue is full*) | `SIEM01` (Wazuh Dashboard) |

### Rodada 3b — `2026-12-02` (pós-tuning do `eve.json` + regras heurísticas `100519`/`100520`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `10:42:38.523` | Tráfego SSH legítimo do host (`10.10.10.1 → 10.10.10.66:22`) dispara `100519` (`ET SCAN Potential SSH Scan`) — registrado para tuning da Fase 4 | `SIEM01` (Wazuh Dashboard) |
| `10:44:09` | Marcação pré-scan (`date -Is`) | `KALI01` (`inicio-rodada3b.txt`) |
| `10:44:26` | Início real do `nmap -sS -Pn -p-` contra `WEB01` (`10.10.10.20`) | `KALI01` (`rodada3b.nmap`) |
| `10:44:31.325` | 1º `ET SCAN` (`mySQL 3306`, `sid: 2010937`) → regra `100519` (nível 5, `T1046`) | `WEB01` / `SIEM01` |
| `10:44:31.885` | 2º `ET SCAN` (`MSSQL 1433`, `sid: 2010935`) → regra `100519` (nível 5, `T1046`) | `WEB01` / `SIEM01` |
| `10:44:32.128` | 3º `ET SCAN` (`VNC 5800-5820`, porta `5802`, `sid: 2002910`) capturado na `ens33` | `WEB01` (`eve.json`) |
| `10:44:32.593` | **Disparo da regra `100520` (nível 10, `T1046`)** no `SIEM01` — **465 ms** após o pacote no sensor | `SIEM01` (`alerts.json` / JSON) |
| `10:44:36` | Término real do scan (`9,63 s`; `fim-rodada3b.txt` em `10:44:41`); demais portas (`5432`, `1521`) geram `100519` (nível 5) | `KALI01` / `SIEM01` |
| `10:45:30`+ | Verificação pós-janela de 60 s no `alerts.json`: **`0` alertas `202` e `0` alertas `203`** (fila saudável) | `SIEM01` (`alerts.json`) |

---

## 4. Detecção

### Comparativo entre camadas e rodadas

| Camada / Regra | Rodada 1 (`2026-11-24`) | Rodada 2b (`2026-11-30`) | Rodada 3 (`2026-12-01`) | Rodada 3b (`2026-12-02`) | Observação |
|---|---|---|---|---|---|
| **Sysmon Event ID 3** (Network Connection) | `0` eventos | Não aplicável a SYN descartado | — | — | Não captura pacotes `SYN` bloqueados pelo firewall ou sem conexão concluída |
| **Wazuh `4101` / `4151`** (Firewall nativo) | N/A | `0` alertas gravados | — | — | `4101` usa `no_log`; `4151` exige 18 `DROP` em 45 s (volume não atingido) |
| **Wazuh `100510`** (Firewall — **análise heurística**, nível 10, `T1046`) | N/A | **7 alertas** (`DC01` + `WIN11-CLI01`) | — | — | Detectou em ~1 min 31 s (~16 s de latência), mas com amostra parcial (`8` `DROP` no `DC01`) |
| **Suricata + Wazuh `86601`** (nativo, nível 3, sem MITRE) | N/A | N/A | **5 alertas `ET SCAN`** em 6 s + `1` `ET HUNTING curl` | Substituído por `100519`/`100520` para `ET SCAN` | Visibilidade total em rede (`66.323` `flow`), porém `flow` no `eve.json` lotou o buffer do agente (`202`/`203`) |
| **Wazuh `100519` / `100520`** (Suricata — **análise heurística**, nível 5 / 10, `T1046`) | N/A | N/A | N/A | **`6` × `100519`** + **`1` × `100520`** (`0` × `202`/`203`) | Latência de **465 ms**; fila saudável após desabilitar `flow` e `stats` no `eve.json` |

### Detalhes técnicos dos alertas validados

#### Camada 2 — Regra `100510` (Windows Firewall `pfirewall.log`, Rodada 2b)
Confirmado no documento JSON (`_index: wazuh-alerts-4.x-2026.11.30`, `_id: 50BtLKIBUG3L-ZzmnB2k`):
- **Decoder nativo:** `windows-firewall` (pai `windows-date-format`).
- **Campos extraídos:** `data.action: "DROP"`, `data.protocol: "TCP"`, `data.srcip: "10.10.10.66"`, `data.dstip: "10.10.10.10"`, `data.dstport: "49665"`.
- **Origem do log:** `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`.
- **Mapeamento MITRE:** `T1046` (`Network Service Discovery` / `Discovery`).
- **Latência observada:** ~16 segundos (`09:28:12` → `09:28:28.321`).

#### Camada 3 — Regra `100520` (Suricata `eve.json`, Rodada 3b)
Confirmado no documento JSON (`_index: wazuh-alerts-4.x-2026.12.02`, `_id: UQz_NqIB6-66V7A__VMp`):
- **Agente:** `agent.id: "003"`, `agent.name: "WEB01"`, `agent.ip: "10.10.10.20"`.
- **Decoder nativo:** `json` sobre `/var/log/suricata/eve.json` (regra pai nativa `86601` em `0475-suricata_rules.xml`).
- **Correlação heurística:** `frequency="3"`, `timeframe="60"`, `<same_field>src_ip</same_field>`, `<same_field>dest_ip</same_field>`, `<different_field>dest_port</different_field>`.
- **Eventos correlacionados:** `mySQL 3306` (`10:44:31.325`) + `MSSQL 1433` (`10:44:31.885`) em `previous_output`, culminando com `VNC 5800-5820` na porta `5802` (`10:44:32.128`) em `full_log`.
- **Mapeamento MITRE:** `rule.mitre.id: ["T1046"]`, `technique: ["Network Service Discovery"]`, `tactic: ["Discovery"]`.
- **Latência observada:** **`465 ms`** (`10:44:32.128` no Suricata → `10:44:32.593` no Wazuh Manager).

---

## 5. Análise

1. **Diagnóstico da lacuna na Rodada 1:** após confirmar no `KALI01` que o `nmap -sS -p-` enumerou `DC01` e `WIN11-CLI01`, consultas no Sysmon Event ID 3 e no Wazuh retornaram zero resultados. Como o Sysmon Event ID 3 registra conexões iniciadas/estabelecidas por processos e não descartes em camada de rede, o *SYN scan* passou invisível.
2. **Ativação do `pfirewall.log` e regra `100510` (Rodadas 2 e 2b):** a `GPO-SOC-Firewall-Log` foi validada via `Get-NetFirewallProfile -PolicyStore ActiveStore` (e exigiu criar manualmente a pasta `LogFiles\Firewall\` no `DC01`). O `wazuh-logtest` revelou que o decoder `windows-firewall` e a regra `4101` (`no_log`) já são nativos; a regra heurística `100510` (`different_dstport`, `frequency="3"`, `timeframe="120"`) detectou o ataque em ambos os alvos Windows, mas expôs que o `pfirewall.log` registra apenas uma fração mínima das portas varridas (`8` linhas no `DC01` e `18` no `WIN11-CLI01`).
   - *Hipótese ainda aberta (fato vs. hipótese):* levantou-se a hipótese de que o `pfirewall.log` só registraria `DROP` para portas com serviço escutando (*listener*). **Fato observado:** no `DC01` as 4 portas presentes nos `DROP` tinham *listener*, mas no `WIN11-CLI01` duas das nove portas (`49666` e `49705`) não tinham. A hipótese permanece não confirmada.
3. **Sensor de rede Suricata e `EXTERNAL_NET: "any"` (Rodada 3):** na `WEB01` (Ubuntu Server `26.04.1 LTS`, Nginx `1.28.3`, Suricata `8.0.3` com `53.598` regras ET Open), como o `KALI01` (`10.10.10.66`) opera na mesma sub-rede `10.10.10.0/24` (*assumed breach*), manter o padrão `EXTERNAL_NET: "!$HOME_NET"` impediria o disparo das assinaturas `ET SCAN` para ataques internos. Configurar `HOME_NET: "[10.10.10.0/24]"` com **`EXTERNAL_NET: "any"`** permitiu detectar o scan em 6 segundos.
4. **Causa raiz do *queue overflow* do agente Wazuh (Rodada 3 → Rodada 3b):** ~60 s após o término da Rodada 3 (`14:56:55`), o Wazuh disparou sequencialmente as regras **`202`** (nível 7 — *Agent event queue is 90% full*) e **`203`** (nível 9 — *Agent event queue is full. Events may be lost.*). A contagem de tipos no `/var/log/suricata/eve.json` comprovou a causa raiz com evidência: dos ~74.550 eventos gravados, **`66.323` eram `flow`** (89% do volume, despejados quando os fluxos das 65.535 portas expiraram) e `873` eram `stats`, contra apenas `19` `alert`. Desabilitar `flow` e `stats` no `eve-log` do `/etc/suricata/suricata.yaml` (o Suricata continua rastreando fluxos em memória e gravando estatísticas em `stats.log`) eliminou completamente o problema: **0 alertas `202`/`203`** na Rodada 3b.
5. **Análise heurística sobre JSON do Suricata (`100519`/`100520`):** no ruleset nativo (`0475-suricata_rules.xml`), todos os alertas do Suricata entram na regra `86601` (nível `3`, sem mapeamento MITRE). Com a `100519` classificando assinaturas `^ET SCAN` (nível 5, `T1046`) e a `100520` correlacionando 3+ portas distintas (`<different_field>dest_port</different_field>`) do mesmo `src_ip` e `dest_ip` em 60 s (nível 10, `T1046`), o alerta consolidado chegou no `SIEM01` em **465 ms**.
6. **Ruído benigno / falsos positivos observados no IDS (material para Fase 4 — Tuning):**
   - `ET INFO Spotify P2P Client` (`sid: 2027397`): tráfego de broadcast UDP do host Windows (`10.10.10.1 → 10.10.10.255:57621`).
   - `ET SCAN Potential SSH Scan` (`100519` em `2026-12-02 10:42:38`): conexão SSH legítima do host Windows (`10.10.10.1`) para `10.10.10.66:22`, observada pela `WEB01` na rede virtual.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto |
|---|---|---|
| IP de origem | `10.10.10.66` (`KALI01`) | Origem não autorizada de varredura TCP SYN contra múltiplos hosts |
| IPs alvo | `10.10.10.10` (`DC01`), `10.10.10.100` (`WIN11-CLI01`), `10.10.10.20` (`WEB01`) | Hosts corporativos varridos sequencialmente |
| Padrão de log (`pfirewall.log`) | `DROP TCP 10.10.10.66 <alvo> <porta_alta> <dstport> 44 S ... RECEIVE` | Pacotes TCP `SYN` (44 bytes) descartados em múltiplas portas distintas (`49665`, `49666`, `49667`, `47001`, entre outras) |
| Assinaturas Suricata (ET Open) | `sid: 2010937` (MySQL `3306`), `2002910` (VNC `5800`–`5820`), `2010935` (MSSQL `1433`), `2010939` (PostgreSQL `5432`), `2010936` (Oracle `1521`), `2034567` (`ET HUNTING curl`) | Assinaturas disparadas na `ens33` da `WEB01` durante o reconhecimento HTTP e o *SYN scan* |
| Regras Wazuh customizadas | `100510` (Firewall, nível `10`), `100519` (Suricata `ET SCAN`, nível `5`), `100520` (Suricata correlação heurística, nível `10`) | Todas mapeadas em MITRE **`T1046`** (*Network Service Discovery*) |

---

## 7. Resposta e recomendações

- **Contenção em ambiente real:**
  - Validar se `10.10.10.66` pertence a um scanner autorizado de vulnerabilidades ou ativo de TI; não sendo autorizado, isolar o host na rede (switch/NAC/firewall) e investigar como obteve acesso à sub-rede interna.
  - Verificar logs de autenticação (`4624`/`4625` no Windows e `journald`/SSH na `WEB01`) e sessões SMB/LDAP/WinRM/HTTP a partir de `10.10.10.66` nos minutos seguintes ao scan.
- **Hardening recomendado:**
  - Restringir acesso administrativo (`5985/WinRM`, `445/SMB`, `3389/RDP`, `22/SSH`) por segmentação de rede e regras de firewall apenas para estações de gestão autorizadas.
  - Habilitar firewall de host (`ufw`/`nftables`) em servidores Linux em produção, mantendo apenas portas de serviço necessárias abertas.
- **Artefatos de detecção e configuração criados:**
  - Coleta de `pfirewall.log` nos agentes Windows: [`configs/wazuh/agent-localfile-pfirewall.xml`](../configs/wazuh/agent-localfile-pfirewall.xml)
  - Coleta de Suricata `eve.json` no agente Linux (`WEB01`): [`configs/wazuh/agent-localfile-suricata.xml`](../configs/wazuh/agent-localfile-suricata.xml)
  - Regra customizada `100510` (Windows Firewall): [`detections/wazuh/windows-firewall_rules.xml`](../detections/wazuh/windows-firewall_rules.xml)
  - Regras customizadas `100519`/`100520` (Suricata IDS): [`detections/wazuh/suricata_custom_rules.xml`](../detections/wazuh/suricata_custom_rules.xml)
  - Guia de instalação, `wazuh-logtest` e amostras de teste: [`detections/wazuh/README.md`](../detections/wazuh/README.md), [`detections/wazuh/amostra-pfirewall.log`](../detections/wazuh/amostra-pfirewall.log) e [`detections/wazuh/amostra-suricata-eve.json`](../detections/wazuh/amostra-suricata-eve.json)
- **Itens registrados para tuning na Fase 4:**
  - Avaliar `ignore="60"` na regra `100510` para suprimir a duplicata observada no `WIN11-CLI01`.
  - Criar exceção/supressão para `ET INFO Spotify P2P Client` (`10.10.10.1 → 10.10.10.255:57621`) e para acessos SSH administrativos legítimos originados da estação de gestão (`10.10.10.1`).

---

## 8. Evidências

### Rodada 1 — Execução do scan e comprovação da lacuna de visibilidade (`2026-11-24`)

![Saída do nmap na Rodada 1 no KALI01](../evidence/fase3/fase3-kali01-t1046-rodada1-nmap.png)
*Evidência 1: saída de `rodada1.nmap` no `KALI01` confirmando 21 portas abertas no `DC01` (`10.10.10.10`) e 2 portas abertas no `WIN11-CLI01` (`10.10.10.100`) em `122,68 s`.*

![Sysmon Event ID 3 vazio no WIN11-CLI01](../evidence/fase3/fase3-win11-t1046-rodada1-sysmon-vazio.png)
*Evidência 2: PowerShell no `WIN11-CLI01` consultando `Microsoft-Windows-Sysmon/Operational` (Event ID 3) para `10.10.10.66` na janela do scan — nenhum evento encontrado.*

![Sysmon Event ID 3 vazio no DC01](../evidence/fase3/fase3-dc01-t1046-rodada1-sysmon-vazio.png)
*Evidência 3: mesma consulta no `DC01` — nenhum evento Sysmon Event ID 3 correspondente ao scan.*

![Wazuh sem eventos na Rodada 1](../evidence/fase3/fase3-siem01-t1046-rodada1-wazuh-vazio.png)
*Evidência 4: Wazuh Dashboard (`Threat Hunting → Events`) buscando `10.10.10.66` no intervalo `11:04:14`–`11:07:00` — zero resultados, comprovando a lacuna de visibilidade antes da coleta do firewall.*

### Rodada 2 e 2b — Habilitação da GPO e detecção no Wazuh com regra `100510` (`2026-11-24` a `2026-11-30`)

![Configurações da GPO-SOC-Firewall-Log](../evidence/fase3/fase3-dc01-t1046-gpo-firewall-log-settings.png)
*Evidência 5: configurações da `GPO-SOC-Firewall-Log` no Group Policy Management (`Log dropped packets: Yes`, `Log successful connections: Yes`, caminho `pfirewall.log`, tamanho máximo `32767` KB).*

![Alertas 100510 no Wazuh Dashboard](../evidence/fase3/fase3-siem01-t1046-rodada2-alertas-100510.png)
*Evidência 6: alertas da regra `100510` (nível 10) no Wazuh Dashboard durante a Rodada 2b — disparo no `DC01` (`09:28:28.321`) e disparo duplicado no `WIN11-CLI01` (`09:28:26.565`, mantido como caso de tuning).*

![JSON do alerta 100510 — Parte 1](../evidence/fase3/fase3-siem01-t1046-rodada2-alerta-json-parte1.png)
*Evidência 7: documento JSON do alerta `100510` no `DC01` (parte 1) mostrando `agent`, `previous_output` com os `DROP` anteriores na porta `49667`, campos extraídos em `data` e `rule.firedtimes: 7`.*

![JSON do alerta 100510 — Parte 2](../evidence/fase3/fase3-siem01-t1046-rodada2-alerta-json-parte2.png)
*Evidência 8: documento JSON do alerta `100510` no `DC01` (parte 2) confirmando o mapeamento MITRE `T1046` (`Network Service Discovery` / `Discovery`), o decoder nativo `windows-firewall` e a diferença de ~16 s entre `full_log` (`09:28:12`) e `timestamp` (`09:28:28.321`).*

### Rodada 3 e 3b — Sensor de rede Suricata na `WEB01`, tuning do `eve.json` e regra `100520` (`2026-12-01` a `2026-12-02`)

![Agentes ativos no Wazuh incluindo WEB01](../evidence/fase3/fase3-siem01-agente-web01-ativo.png)
*Evidência 9: tela `Endpoints` do Wazuh Dashboard confirmando os 3 agentes ativos na versão `v4.14.10`, incluindo o novo sensor `WEB01` (`003`, `10.10.10.20`, Ubuntu `26.04.1 LTS`).*

![Saída do nmap na Rodada 3 no KALI01](../evidence/fase3/fase3-kali01-t1046-rodada3-nmap.png)
*Evidência 10: execução da Rodada 3 no `KALI01` (`nmap -sS -Pn -p- -oA rodada3 10.10.10.20`), concluída em `11,73 s` com `22/tcp ssh` e `80/tcp http` abertas.*

![Alertas 86601 do Suricata e início de fila cheia na Rodada 3](../evidence/fase3/fase3-siem01-t1046-rodada3-suricata-86601-e-fila.png)
*Evidência 11: Wazuh Dashboard na Rodada 3 exibindo os 5 alertas `ET SCAN` chegando via regra nativa `86601` (nível 3) entre `14:55:53` e `14:55:59`, seguidos pelo aviso de fila em 90% (`202`, nível 7) às `14:56:55`.*

![Sequência de alertas 203 Agent event queue is full](../evidence/fase3/fase3-siem01-t1046-rodada3-fila-cheia-203.png)
*Evidência 12: sequência de alertas `203` (nível 9 — `Agent event queue is full. Events may be lost.`) gerados entre `14:56:55` e `14:57:18` devido à descarga de `66.323` eventos `flow` no `eve.json`.*

![Alertas 100520 e 100519 na Rodada 3b pós-tuning](../evidence/fase3/fase3-siem01-t1046-rodada3b-alertas-100520.png)
*Evidência 13: Wazuh Dashboard na Rodada 3b confirmando o disparo da regra heurística `100520` (nível 10) e das regras `100519` (nível 5) para o scan contra a `WEB01`, sem nenhum alerta de fila cheia (`202`/`203`), além do caso de tuning `ET SCAN Potential SSH Scan` do host `10.10.10.1` às `10:42:38`.*

![JSON do alerta 100520 — Parte 1](../evidence/fase3/fase3-siem01-t1046-rodada3b-alerta-json-parte1.png)
*Evidência 14: documento JSON do alerta `100520` (parte 1) mostrando `agent` `003` (`WEB01`) e `previous_output` com as duas assinaturas `ET SCAN` anteriores (MySQL `3306` em `10:44:31.325` e MSSQL `1433` em `10:44:31.885`).*

![JSON do alerta 100520 — Parte 2](../evidence/fase3/fase3-siem01-t1046-rodada3b-alerta-json-parte2.png)
*Evidência 15: documento JSON do alerta `100520` (parte 2) detalhando o 3º evento que disparou a correlação (`ET SCAN Potential VNC Scan 5800-5820`, `sid: 2002910`, `dest_port: 5802`, `timestamp: 10:44:32.128298`).*

![JSON do alerta 100520 — Parte 3](../evidence/fase3/fase3-siem01-t1046-rodada3b-alerta-json-parte3.png)
*Evidência 16: documento JSON do alerta `100520` (parte 3) confirmando `rule.level: 10`, `rule.id: 100520`, `frequency: 3`, mapeamento MITRE `T1046` (`Network Service Discovery` / `Discovery`), `location: /var/log/suricata/eve.json` e `timestamp: 10:44:32.593-0300` (`465 ms` de latência).*

---

## 9. Lições aprendidas

- **Telemetria de endpoint não substitui telemetria de rede:** mesmo com Sysmon (SwiftOnSecurity) e auditoria avançada ativos, um *SYN scan* completo ficou invisível na Rodada 1; mesmo após habilitar o `pfirewall.log`, o firewall registrou apenas 8 linhas `DROP` no `DC01` frente a ~65 mil portas filtradas, enquanto o Suricata enxergou todos os **66.323 fluxos** na rede e disparou alertas em segundos.
- **`EXTERNAL_NET` precisa refletir o modelo de ameaça:** em cenários de ameaça interna / *assumed breach* na mesma sub-rede (`10.10.10.0/24`), deixar `EXTERNAL_NET: "!$HOME_NET"` no Suricata cega regras `ET SCAN` contra atacantes internos; ajustar para `EXTERNAL_NET: "any"` resolveu essa lacuna.
- **Volume de telemetria sem filtro derruba o pipeline do SIEM:** ingerir `event_type: "flow"` de um IDS diretamente no agente Wazuh (buffer padrão de 5.000 eventos / 500 EPS) causou *queue overflow* (`202`/`203`) ~60 s após o `nmap -p-`, o que em produção poderia descartar alertas críticos subsequentes. Filtrar `flow` e `stats` na origem (`eve-log` do Suricata) curou a fila sem perder detecção.
- **Correlação heurística em JSON usa `<same_field>` / `<different_field>`:** diferente do decoder `windows-firewall` (que extrai campos estáticos `srcip`/`dstip`/`dstport`), eventos JSON do Suricata expõem campos dinâmicos (`src_ip`/`dest_ip`/`dest_port`), exigindo `<same_field>` e `<different_field>` validados previamente no `wazuh-logtest`.
- **Sempre testar no `wazuh-logtest` e validar timestamps primários:** evitou decoders redundantes, revelou `<options>no_log</options>` na `4101`, confirmou o disparo da `100519`/`100520` antes do deploy e permitiu medir com precisão a evolução de latência (**~16 s** no `pfirewall.log` → **`465 ms`** no Suricata + `100520`).
