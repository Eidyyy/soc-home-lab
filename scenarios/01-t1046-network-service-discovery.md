# Cenário 01: Varredura de rede e serviços (`T1046`)

| Campo | Valor |
|---|---|
| Datas das execuções | `2026-11-24` (Rodada 1) · `2026-11-27` (Rodada 2) · `2026-11-30` (Rodada 2b) |
| Técnica (MITRE ATT&CK) | `T1046`: Network Service Discovery (Tática: Discovery) |
| Origem | `KALI01` (`10.10.10.66`) |
| Alvos | `DC01` (`10.10.10.10`) e `WIN11-CLI01` (`10.10.10.100`) |
| Ferramenta usada | `Nmap 7.99` (TCP SYN scan completo, portas `1`–`65535`) |
| Método de detecção | **Análise heurística** no Wazuh (regra customizada `100510`) sobre `pfirewall.log` |
| Severidade avaliada | **Média** (reconhecimento ativo interno; regra configurada em nível `10` no Wazuh) |
| Status do cenário | Rodadas 1 e 2 concluídas · Rodada 3 (Suricata no `WEB01`) planejada |

---

## 1. Resumo

Foi simulada uma varredura TCP SYN completa (`-p-`) a partir do `KALI01` (`10.10.10.66`) contra o controlador de domínio `DC01` (`10.10.10.10`) e a estação `WIN11-CLI01` (`10.10.10.100`) para comparar a visibilidade do SOC em etapas. Na **Rodada 1** (apenas Sysmon + auditoria Windows), o ataque passou completamente despercebido — nenhum evento no Sysmon (Event ID 3) e nenhum alerta no Wazuh. Na **Rodada 2**, após habilitar o log do Windows Firewall via GPO (`GPO-SOC-Firewall-Log`), coletar o `pfirewall.log` pelos agentes e criar a regra customizada **`100510`** usando **análise heurística** sobre o decoder nativo do Wazuh, o SIEM gerou **7 alertas de nível 10 (`T1046`)** cobrindo ambos os alvos. A investigação também expôs uma limitação importante: o `pfirewall.log` registrou pouquíssimas linhas `DROP` frente às ~65 mil portas filtradas por host, justificando a futura **Rodada 3** com sensor de rede (Suricata).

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
```

### O que cada flag faz
- `-sS`: **TCP SYN scan** (*half-open*): envia `SYN`; se o alvo responde `SYN/ACK`, a porta está aberta e o Nmap envia `RST` sem concluir o *three-way handshake*.
- `-Pn`: pula a fase de descoberta por *ping* (trata os hosts como ativos mesmo se ICMP estiver bloqueado).
- `-T4`: perfil de temporização agressivo (usado na Rodada 1; omitido nas Rodadas 2 e 2b, que rodaram no perfil padrão `-T3`, explicando a diferença de ~123 s para ~148 s).
- `-p-`: varre todas as **65.535** portas TCP.
- `-oA <prefixo>`: grava a saída nos três formatos (`.nmap`, `.gnmap` e `.xml`).

### Superfície descoberta nos alvos (consistente nas 3 execuções)
- **`DC01` (`10.10.10.10`):** **21 portas TCP abertas** (`53/domain`, `88/kerberos-sec`, `135/msrpc`, `139/netbios-ssn`, `389/ldap`, `445/microsoft-ds`, `464/kpasswd5`, `593/http-rpc-epmap`, `636/ldapssl`, `3268/globalcatLDAP`, `3269/globalcatLDAPssl`, `5985/wsman`, `9389/adws` e 8 portas RPC dinâmicas na faixa `49664`–`49700`) e **65.514 portas filtradas** (`no-response`).
- **`WIN11-CLI01` (`10.10.10.100`):** **2 portas TCP abertas** (`135/msrpc` e `5040`) e **65.533 portas filtradas** (`no-response`).

Saídas completas do Nmap arquivadas em:
- [`evidence/t1046/rodada1.nmap`](../evidence/t1046/rodada1.nmap)
- [`evidence/t1046/rodada2.nmap`](../evidence/t1046/rodada2.nmap)
- [`evidence/t1046/rodada2b.nmap`](../evidence/t1046/rodada2b.nmap)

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

---

## 4. Detecção

### Comparativo entre rodadas

| Camada / Regra | Rodada 1 (`2026-11-24`) | Rodada 2b (`2026-11-30`) | Observação |
|---|---|---|---|
| **Sysmon Event ID 3** (Network Connection) | `0` eventos | Não é fonte primária de SYN descartado | Não captura pacotes `SYN` bloqueados pelo firewall ou sem conexão concluída |
| **Wazuh regra nativa `4101`** (*Firewall drop event*, nível 5) | N/A | `0` alertas gravados | Possui `<options>no_log</options>` em `0900-firewall_rules.xml`; conta em memória para correlação, mas não grava alerta |
| **Wazuh regra nativa `4151`** (*Multiple Firewall drop events*, nível 10) | N/A | `0` alertas gravados | Exige `18` eventos `4101` do mesmo IP em `45 s`; não disparou devido ao baixo volume de `DROP` no `pfirewall.log` |
| **Wazuh regra customizada `100510`** (nível 10, `T1046`) | N/A | **7 alertas** em `ossec-alerts-30.json` | **Análise heurística**: `frequency="3"`, `timeframe="120"`, `<same_srcip />`, `<same_dstip />`, `<different_dstport />` |

### Detalhes técnicos do alerta validado (`100510`)
Confirmado diretamente no documento JSON do Wazuh (`_index: wazuh-alerts-4.x-2026.11.30`, `_id: 50BtLKIBUG3L-ZzmnB2k`):
- **Decoder nativo:** `windows-firewall` (pai `windows-date-format`) — não foi necessário decoder customizado.
- **Campos extraídos:** `data.action: "DROP"`, `data.protocol: "TCP"`, `data.srcip: "10.10.10.66"`, `data.dstip: "10.10.10.10"`, `data.srcport: "49080"`, `data.dstport: "49665"`.
- **Origem do log:** `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` (lido diretamente pelo agente, sem precisar de `Sysnative`).
- **Mapeamento MITRE:** `rule.mitre.id: ["T1046"]`, `technique: ["Network Service Discovery"]`, `tactic: ["Discovery"]`.
- **Latência observada:** ~16 segundos entre o timestamp da linha no `pfirewall.log` (`09:28:12`) e o timestamp de geração do alerta no manager (`09:28:28.321`).

### O que o SIEM ainda não pegou (lacuna residual)
- Embora o Nmap tenha encontrado **65.514 portas filtradas** no `DC01` e **65.533** no `WIN11-CLI01`, o `pfirewall.log` registrou apenas **8 linhas `DROP TCP`** no `DC01` (4 portas distintas em pares: `SYN` inicial + retransmissão do Nmap) e **18 linhas `DROP TCP`** no `WIN11-CLI01`.
- Isso significa que o log do Windows Firewall sozinho oferece **visibilidade parcial** contra varredura de portas e depende de um limiar baixo (`frequency="3"`), o que aumenta o risco de falsos positivos em produção se não for combinado com um sensor de rede (como o Suricata na Rodada 3).

---

## 5. Análise

1. **Diagnóstico da lacuna na Rodada 1:** após confirmar no `KALI01` que o `nmap -sS -p-` atingiu e enumerou ambos os alvos, consultas diretas no `DC01` e no `WIN11-CLI01` (`Get-WinEvent` no canal `Microsoft-Windows-Sysmon/Operational`, Event ID `3`, filtrando `10.10.10.66`) e no Wazuh Dashboard retornaram zero registros. Como o Sysmon Event ID 3 monitora conexões estabelecidas/iniciadas por processos e não descartes de firewall em camada de rede, um *SYN scan* silencioso passa fora do seu campo de visão.
2. **Ativação de nova fonte de telemetria:** foi criada a `GPO-SOC-Firewall-Log` para registrar pacotes descartados e conexões permitidas em `pfirewall.log` (`32767` KB). Dois obstáculos operacionais reais foram diagnosticados durante a validação: `netsh advfirewall` não refletia a política de GPO (resolvido verificando `Get-NetFirewallProfile -PolicyStore ActiveStore`) e o `DC01` só passou a gravar o arquivo após a criação manual da pasta `C:\Windows\System32\LogFiles\Firewall\`.
3. **Descoberta do pipeline nativo do Wazuh:** ao testar linhas reais no `wazuh-logtest`, constatou-se que o Wazuh já decodifica o `pfirewall.log` nativamente (`windows-firewall` → regra `4101`). Ao conferir `ossec-alerts-30.json`, observou-se `100510 = 7`, `4101 = 0` e `4151 = 0`: a `4101` tem `<options>no_log</options>` (não grava alerta, mas alimenta regras filhas), e a `4151` exige 18 `DROP` em 45 s (volume que o `pfirewall.log` não atingiu).
4. **Análise heurística aplicada:** a regra `100510` correlaciona descartes da `4101` exigindo **mesmo IP de origem**, **mesmo IP de destino** e **3 ou mais portas de destino distintas** (`<different_dstport />`) em 120 segundos — característica comportamental típica de descoberta de serviços, mais específica do que apenas contar pacotes descartados na mesma porta.
5. **Hipótese investigada e ainda aberta (fato vs. hipótese):** levantou-se a hipótese de que o `pfirewall.log` só registraria `DROP` para portas com serviço escutando (*listener*). **Fato observado:** no `DC01` as 4 portas presentes nos `DROP` realmente tinham *listener*, porém no `WIN11-CLI01` duas das nove portas registradas (`49666` e `49705`) **não tinham**. Portanto, essa explicação permanece como **hipótese não confirmada**, pendente de teste controlado futuro.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto |
|---|---|---|
| IP de origem | `10.10.10.66` (`KALI01`) | Origem não autorizada de varredura TCP SYN contra múltiplos hosts |
| IPs alvo | `10.10.10.10` (`DC01`), `10.10.10.100` (`WIN11-CLI01`) | Hosts corporativos varridos sequencialmente |
| Padrão de log (`pfirewall.log`) | `DROP TCP 10.10.10.66 <alvo> <porta_alta> <dstport> 44 S ... RECEIVE` | Pacotes TCP `SYN` (44 bytes) descartados em múltiplas portas distintas (`49665`, `49666`, `49667`, `47001`, entre outras) |
| Regra / Assinatura | Wazuh `rule.id: 100510` (nível `10`, MITRE `T1046`) | Correlação heurística de 3+ portas distintas descartadas em 120 s |

---

## 7. Resposta e recomendações

- **Contenção em ambiente real:**
  - Validar se `10.10.10.66` pertence a um scanner autorizado de vulnerabilidades ou ativo de TI; não sendo autorizado, isolar o host na rede (switch/NAC/firewall) e investigar como obteve acesso à sub-rede interna.
  - Verificar logs de autenticação (`4624`/`4625`) e criação de sessões SMB/LDAP/WinRM a partir de `10.10.10.66` nos minutos seguintes ao scan (pos-reconhecimento).
- **Hardening recomendado:**
  - Restringir acesso administrativo (`5985/WinRM`, `445/SMB`, `3389/RDP`) por segmentação de rede e regras de Windows Firewall apenas para estações de gestão autorizadas.
  - Reduzir superfície exposta nas estações de trabalho (`WIN11-CLI01`).
- **Artefatos de detecção criados:**
  - Configuração de coleta nos agentes: [`configs/wazuh/agent-localfile-pfirewall.xml`](../configs/wazuh/agent-localfile-pfirewall.xml)
  - Regra customizada `100510`: [`detections/wazuh/windows-firewall_rules.xml`](../detections/wazuh/windows-firewall_rules.xml)
  - Guia de instalação, `wazuh-logtest` e amostra de teste: [`detections/wazuh/README.md`](../detections/wazuh/README.md) e [`detections/wazuh/amostra-pfirewall.log`](../detections/wazuh/amostra-pfirewall.log)
- **Próximos passos de detecção e tuning (Fase 3 / Fase 4):**
  - **Rodada 3 (`WEB01` + Suricata):** adicionar sensor IDS de rede para enxergar todos os pacotes `SYN` na rede, eliminando a dependência exclusiva do `pfirewall.log`.
  - **Tuning da `100510` (Fase 4):** avaliar a adição de `ignore="60"` para suprimir o disparo duplicado observado no `WIN11-CLI01` (mantido sem `ignore` por ora de forma intencional) e criar lista de exceção para scanners legítimos ou clientes administrativos conhecidos.

---

## 8. Evidências

### Rodada 1 — Execução do scan e comprovação da lacuna de visibilidade (`2026-11-24`)

![Saída do nmap na Rodada 1 no KALI01](../evidence/fase3-kali01-t1046-rodada1-nmap.png)
*Evidência 1: saída de `rodada1.nmap` no `KALI01` confirmando 21 portas abertas no `DC01` (`10.10.10.10`) e 2 portas abertas no `WIN11-CLI01` (`10.10.10.100`) em `122,68 s`.*

![Sysmon Event ID 3 vazio no WIN11-CLI01](../evidence/fase3-win11-t1046-rodada1-sysmon-vazio.png)
*Evidência 2: PowerShell no `WIN11-CLI01` consultando `Microsoft-Windows-Sysmon/Operational` (Event ID 3) para `10.10.10.66` na janela do scan — nenhum evento encontrado.*

![Sysmon Event ID 3 vazio no DC01](../evidence/fase3-dc01-t1046-rodada1-sysmon-vazio.png)
*Evidência 3: mesma consulta no `DC01` — nenhum evento Sysmon Event ID 3 correspondente ao scan.*

![Wazuh sem eventos na Rodada 1](../evidence/fase3-siem01-t1046-rodada1-wazuh-vazio.png)
*Evidência 4: Wazuh Dashboard (`Threat Hunting → Events`) buscando `10.10.10.66` no intervalo `11:04:14`–`11:07:00` — zero resultados, comprovando a lacuna de visibilidade antes da coleta do firewall.*

### Rodada 2 — Habilitação da GPO e detecção no Wazuh com regra `100510` (`2026-11-24` a `2026-11-30`)

![Configurações da GPO-SOC-Firewall-Log](../evidence/fase3-dc01-t1046-gpo-firewall-log-settings.png)
*Evidência 5: configurações da `GPO-SOC-Firewall-Log` no Group Policy Management (`Log dropped packets: Yes`, `Log successful connections: Yes`, caminho `pfirewall.log`, tamanho máximo `32767` KB).*

![Alertas 100510 no Wazuh Dashboard](../evidence/fase3-siem01-t1046-rodada2-alertas-100510.png)
*Evidência 6: alertas da regra `100510` (nível 10) no Wazuh Dashboard durante a Rodada 2b — disparo no `DC01` (`09:28:28.321`) e disparo duplicado no `WIN11-CLI01` (`09:28:26.565`, mantido como caso de tuning).*

![JSON do alerta 100510 — Parte 1](../evidence/fase3-siem01-t1046-rodada2-alerta-json-parte1.png)
*Evidência 7: documento JSON do alerta `100510` no `DC01` (parte 1) mostrando `agent`, `previous_output` com os `DROP` anteriores na porta `49667`, campos extraídos em `data` e `rule.firedtimes: 7`.*

![JSON do alerta 100510 — Parte 2](../evidence/fase3-siem01-t1046-rodada2-alerta-json-parte2.png)
*Evidência 8: documento JSON do alerta `100510` no `DC01` (parte 2) confirmando o mapeamento MITRE `T1046` (`Network Service Discovery` / `Discovery`), o decoder nativo `windows-firewall` (`windows-date-format`) e a diferença de ~16 s entre `full_log` (`09:28:12`) e `timestamp` (`09:28:28.321`).*

---

## 9. Lições aprendidas

- **Telemetria de endpoint não substitui telemetria de rede:** mesmo com Sysmon (SwiftOnSecurity) e auditoria avançada do Windows ativos, um *SYN scan* completo ficou invisível na Rodada 1; mesmo após habilitar o `pfirewall.log`, a amostra de pacotes descartados registrados foi muito pequena frente às ~65 mil portas testadas.
- **Sempre testar no `wazuh-logtest` antes de criar decoders:** evitou manter um decoder customizado redundante e revelou rapidamente o comportamento `<options>no_log</options>` da regra nativa `4101`.
- **Regras nativas nem sempre se encaixam no volume real do ambiente:** a regra nativa `4151` não disparou porque exigia 18 `DROP` em 45 s; a **análise heurística** da `100510` (baseada em `different_dstport`) detectou o ataque em ~1 min 31 s com apenas 3 portas distintas.
- **Validar timestamps na própria evidência primária:** o arquivo `fim-rodada2b.txt` marcava `09:34:10` (executado minutos depois), mas o rodapé de `rodada2b.nmap` preservou o término exato (`09:28:32`, `147,92 s`), permitindo reconstruir a linha do tempo com precisão.
