# Cenário 06: Exfiltração simples por protocolo alternativo (`T1048` / `T1048.003`)

| Campo | Valor |
|---|---|
| Data das execuções | `2026-12-14` (Rodada 1 — Baseline nativo; Rodada 2 — Validação ao vivo das 5 regras heurísticas `100570`–`100574`) |
| Técnicas (MITRE ATT&CK) | `T1048`: Exfiltration Over Alternative Protocol · `T1048.003`: Exfiltration Over Unencrypted Non-C2 Protocol (Tática: Exfiltration) · `T1074`/`T1560`: Data Staged / Archive Collected Data (contexto de preparo) · `T1059.001`: PowerShell |
| Origem (endpoint comprometido) | `WIN11-CLI01` (`10.10.10.100`, Windows 11 Pro no domínio `soclab.local`, sessão `SOCLAB\Administrator`) |
| Destino (receptor do adversário) | `KALI01` (`10.10.10.66` — receptor HTTP `8080/tcp` e receptor DNS `53/udp`) + DNS corporativo `DC01` (`10.10.10.10:53/udp`) |
| Método de detecção | Defesa em profundidade em **2 camadas**: rede via **Suricata `8.0.3`** (`WEB01`, `eve.json`: `http` + `alert` ET Open + `dns` v3) e endpoint via **Sysmon** (`WIN11-CLI01`, Event ID `3` *NetworkConnect* e Event ID `22` *DNSQuery*) + **análise heurística** customizada no Wazuh (`100570`–`100574`, níveis `8` a `12`) |
| Severidade avaliada | **Crítica** (exfiltração completa de arquivo `.zip` via HTTP `POST` em porta alternativa subnotificada em nível `3` no baseline + exfiltração completa via consultas DNS codificadas com reconstrução ao vivo e **`0` alertas** no baseline) |
| Status do cenário | **Concluído** (Rodadas 1 e 2 executadas; todas as 5 regras `100570`–`100574` validadas ao vivo com `22` alertas, `0` falsos positivos e latência `592–599 ms` na rede / `1.963–1.986 ms` no endpoint) |

---

## 1. Resumo

Para encerrar a **Fase 3**, foi simulada a técnica **`T1048.003` (Exfiltration Over Unencrypted Non-C2 Protocol)** usando dados **100% fictícios e benignos**, cobrindo os **dois vetores mais relevantes em operações reais de SOC**:
- **Vetor 1 (mais frequente no dia a dia corporativo):** *staging* local de arquivo fictício compactado (`C:\Temp\soclab-exfil\pacote_ficticio.zip`, `35.098` bytes) seguido de upload via **HTTP `POST`** para IP literal em porta alternativa (`http://10.10.10.66:8080/upload/...`), executado por dois clientes CLI reais distintos (**`powershell.exe` `Invoke-WebRequest`** e **`curl.exe`**).
- **Vetor 2 (clássico de evasão de firewall/proxy):** **exfiltração via consultas DNS codificadas em hexadecimal**, testada tanto pelo caminho corporativo padrão via DNS interno (**Vetor 2a:** `10` consultas `<seq>-<30hex>.<subdominio>` ao `DC01`) quanto diretamente contra um receptor UDP/53 no adversário (**Vetor 2b:** `5` chunks hex + `end` contra `10.10.10.66:53`, com reconstrução integral do texto no `KALI01`).

O experimento comprovou empiricamente lacunas graves do ruleset padrão do Wazuh `4.14.10` e validou a complementaridade entre **Suricata** (rede) e **Sysmon** (endpoint) usando **análise heurística**:

1. **Rodada 1 — Baseline nativo (`2026-12-14`, `09:11:08`–`09:14:35`):**
   - **Cobertura nativa `T1048` inexistente:** a auditoria pré-voo em `/var/ossec/ruleset/rules/` encontrou apenas `3` regras mapeadas para `T1048` — todas restritas a **Amazon Security Lake** (`0990-amazon-security-lake_rules.xml`), com **`0` regras nativas** para Windows, Sysmon ou Suricata.
   - **Vetor 1 (HTTP `POST` `:8080`):** ambos os envios de `35.098` bytes chegaram intactos no `KALI01` (`200 OK`). O Suricata ET Open na `WEB01` disparou **8 assinaturas pertinentes** (`ET HUNTING ZIP file exfiltration over raw TCP`, `ET HUNTING curl User-Agent to Dotted Quad`, `ET INFO Dotted Quad Host ZIP Request`, `ET INFO Windows Powershell User-Agent Usage`, `ET INFO Python BaseHTTP ServerBanner`), **porém todas entraram no SIEM como regra genérica `86601` (nível `3`, sem MITRE)**. No endpoint (`WIN11-CLI01`), o Sysmon ID `3` gravou localmente as conexões, mas gerou **`0` alertas no SIEM** porque a regra nativa `92101` captura `powershell.exe` sobre TCP em **`level="0"`** e só escala nas portas `135`, `389` e `5985` (além de o `curl.exe` encerrar rápido o suficiente para aparecer como `Image: <unknown process>` no Sysmon ID `3`).
   - **Vetores 2a e 2b (DNS Exfiltration):** **ponto cego total (`0` alertas no SIEM)**. Todas as `16` consultas DNS (`10` via `DC01` + `6` direto pro `KALI01`) foram registradas localmente pelo Sysmon Event ID `22` (`powershell.exe`) e as `6` diretas ao `KALI01` constaram no `eve.json` do Suricata (`dns` v3, `NXDOMAIN`, `0` alertas ET Open), mas morreram silenciosamente nas regras base `61650` e `86603` (ambas `level="0"`), permitindo ao `KALI01` reconstruir intacta a mensagem `SOCLAB-EXFIL-DIRETO-KALI-DADO-FICTICIO-CENARIO06-T1048-OK`.
2. **Criação e validação das regras de análise heurística (`100570`–`100574`) — Rodada 2 (`09:50:51`–`09:52:47`):**
   - Criado e instalado [`detections/wazuh/t1048_exfiltration_rules.xml`](../detections/wazuh/t1048_exfiltration_rules.xml) no `SIEM01` (aprovado limpo em `wazuh-analysisd -t`), usando critérios comportamentais genéricos (na Rodada 2 os domínios DNS foram trocados de `*.exfil.*` para `*.r2.*` para provar independência de palavra-chave).
   - **Todas as 5 regras dispararam ao vivo (`22` alertas no total, `0` falsos positivos):**
     - **`100570` (nível `8`, `WEB01` Suricata `http`):** `2`× (`POST /upload/r2_ps_pacote.zip` e `r2_curl_pacote.zip` para IP direto) — latência **`599 ms`**.
     - **`100571` (nível `10`, `WEB01` Suricata `alert`):** `4`× (elevação das assinaturas `ET INFO Dotted Quad Host ZIP`, `ET HUNTING ZIP file exfiltration` e `ET HUNTING curl User-Agent to Dotted Quad`) — latência **`592 ms`**.
     - **`100572` (nível `8`, `WIN11-CLI01` Sysmon ID `3`):** `1`× (`powershell.exe → 10.10.10.66:8080`, herdando de `<if_sid>61605, 92101</if_sid>`) — latência **`1.963 ms`**.
     - **`100573` (nível `8`, `WIN11-CLI01` Sysmon ID `22`):** `12`× (subdomínios hexadecimais `>= 16` chars em `.r2.soclab.test` e `.r2.kali.lab`) — latência **`1.970 ms`**.
     - **`100574` (nível `12`, Crítico — correlação heurística de rajada DNS):** `3`× (`2`× no Vetor 2a nos chunks `05` e `10`, e `1`× no Vetor 2b no chunk `05` enquanto o `KALI01` reconstruía `SOCLAB-R2-EXFIL-DIRETO-KALI-DADO-FICTICIO-T1048-VALIDADO`) — latência **`1.986 ms`**.

---

## 2. Pré-voo e desenho dos testes

Antes da Rodada 1, o pré-voo confirmou a integridade da telemetria nas VMs e auditou o ruleset padrão:
- **Relógios, IPs e agentes:** todas as VMs sincronizadas em `UTC-3` (`E. South America Standard Time` no `WIN11-CLI01` `10.10.10.100`; `America/Sao_Paulo` na `WEB01` `10.10.10.20`, `SIEM01` `10.10.10.30` e `KALI01` `10.10.10.66`). `agent_control -l` no `SIEM01` confirmou `WIN11-CLI01` (`001`), `DC01` (`002`) e `WEB01` (`003`) todos `Active`.
- **Sysmon (`WIN11-CLI01`):** comprovado ativo tanto para **Event ID `3`** (*NetworkConnect*, já registrando conexões de `curl.exe` e `OneDrive.exe`) quanto para **Event ID `22`** (*DNSQuery*).
- **Suricata `8.0.3` (`WEB01`):** `suricata` e `wazuh-agent` `active`; `/etc/suricata/suricata.yaml` confirmado com `alert`, `http` (`extended: yes`), `dns`, `tls` (`extended: yes`) e `files` ativos no `eve-log`, mantendo `flow` e `stats` desligados (sem risco de *queue overflow* `202`/`203`).
- **Auditoria do ruleset nativo no `SIEM01` (`Wazuh 4.14.10`):**
  - `grep -rn "T1048" /var/ossec/ruleset/rules/` retornou apenas `3` linhas em `0990-amazon-security-lake_rules.xml` (`T1048.001`), ou seja, **`0` regras nativas** para Windows/Sysmon/Suricata.
  - `0475-suricata_rules.xml`: apenas `86601` (`event_type: "alert"`) possui nível `3` (sem MITRE); `86602` (`http`), `86603` (`dns`), `86604` (`tls`) e `86600` (`fileinfo`) estão em **`level="0"`**.
  - `0595-win-sysmon_rules.xml` + `0810-sysmon_id_3.xml`: `61605` (`sysmon_event3`) e `92101` (`powershell.exe` sobre `tcp`) ficam em **`level="0"`** (escalando apenas nas portas `135`, `389` e `5985`); `61650` (`sysmon_event_22`) fica em **`level="0"`** com **zero regras filhas** em todo o Wazuh.

### Escopo controlado das rodadas

| Rodada | Horário (UTC-3) | Estado do SIEM | Vetores executados (`WIN11-CLI01` → `KALI01` / `DC01`) | Objetivo |
|---|---|---|---|---|
| **Rodada 1 (Baseline)** | `09:11:08`–`09:14:35` | Regras nativas do Wazuh `4.14.10` + Suricata ET Open | **Staging:** `dados_ficticios.txt` (`93.789` B) → `pacote_ficticio.zip` (`35.098` B) · **Vetor 1:** HTTP `POST :8080` via `powershell.exe` e `curl.exe` · **Vetor 2a:** `10` queries hex via `DC01` (`*.exfil.soclab.test`) · **Vetor 2b:** `6` queries hex direto ao `KALI01:53` (`*.exfil.kali.lab`) | Medir visibilidade real das camadas endpoint e rede sem regras customizadas |
| **Rodada 2 (Validação)** | `09:50:51`–`09:52:47` | [`t1048_exfiltration_rules.xml`](../detections/wazuh/t1048_exfiltration_rules.xml) ativo (`100570`–`100574`) | Mesmos 3 vetores alterando URIs (`r2_ps_pacote.zip`, `r2_curl_pacote.zip`) e domínios (`*.r2.soclab.test`, `*.r2.kali.lab`) para eliminar dependência de string fixa `exfil` | Validar ao vivo as 5 regras heurísticas, medir latência e comprovar `0` FPs |

### Comandos defensivos de verificação utilizados

```powershell
# WIN11-CLI01 — inspeção local de Sysmon Event ID 3 (NetworkConnect) e ID 22 (DNSQuery)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3} -MaxEvents 20 |
  Where-Object { $_.Message -match "10\.10\.10\.66" } |
  Select-Object TimeCreated, @{n='Resumo';e={($_.Message -split "`n" | Select-String "RuleName:|Image:|Protocol:|DestinationIp:|DestinationPort:") -join " | "}} | Format-Table -Wrap

Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=22} -MaxEvents 50 |
  Where-Object { $_.Message -match "exfil\." } |
  Select-Object TimeCreated, @{n='Resumo';e={($_.Message -split "`n" | Select-String "Image:|QueryName:|QueryStatus:") -join " | "}} | Format-Table -Wrap
```

```bash
# WEB01 — inspecionar JSON real do Suricata 8.0.3 (HTTP, fileinfo, alert e DNS v3)
sudo grep -E '2026-12-14T09:1(1|2|4):' /var/log/suricata/eve.json | grep -E '"10.10.10.66"|exfil\.' | \
  jq -c '{ts:.timestamp, type:.event_type, src:.src_ip, dst:.dest_ip, dport:.dest_port, http:.http, dns:.dns, file:.fileinfo.filename, sig:.alert.signature}' | head -n 25

sudo grep 'exfil\.' /var/log/suricata/eve.json | \
  jq -c '{ts:.timestamp, type:.dns.type, src:.src_ip, dst:.dest_ip, dport:.dest_port, q:(.dns.queries[0].rrname // "-"), rcode:.dns.rcode}' | head -n 20

# SIEM01 — consultar alertas 100570-100574 e medir latência ponta a ponta
sudo grep -E '"id":"10057[0-4]"' /var/ossec/logs/alerts/alerts.json | \
  jq -r '[.timestamp, .agent.name, .rule.id, .rule.level, ((.rule.mitre.id // ["-"]) | join(",")), .rule.description] | @tsv'

for id in 100570 100571 100572 100573 100574; do
  echo "=== Regra $id ==="
  sudo grep "\"id\":\"$id\"" /var/ossec/logs/alerts/alerts.json | tail -n 1 | \
    jq -c '{siem_ts:.timestamp, src_ts:(.data.win.system.systemTime // .data.timestamp), agent:.agent.name, level:.rule.level, desc:.rule.description}'
done
```

---

## 3. Linha do tempo (`2026-12-14`, UTC-3)

### Rodada 1 — Baseline nativo

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `09:11:08`–`09:11:09` | **Staging + Vetor 1 (PowerShell):** `pacote_ficticio.zip` (`35.098` bytes) enviado via `Invoke-WebRequest -Method Post` para `http://10.10.10.66:8080/upload/ps_pacote.zip`; `KALI01` recebe `35.098` bytes (`/tmp/exfil_rx_091109.bin`, `200 OK`) | `WIN11-CLI01` / `KALI01` |
| `09:11:10`–`09:11:12.007` | Sysmon ID `3` registra localmente `powershell.exe → 10.10.10.66:8080` (`0` alertas no SIEM); Suricata registra `http`, `fileinfo` e `5` assinaturas (`2027262`, `2033355`, `2035478`, `2071744`, `2034635`) que chegam no `SIEM01` apenas como **`86601` nível `3` sem MITRE** | `WIN11-CLI01` / `WEB01` / `SIEM01` |
| `09:11:12`–`09:11:14.700` | **Vetor 1 (`curl.exe`):** `POST /upload/curl_pacote.zip` (`35.098` bytes → `/tmp/exfil_rx_091112.bin`, `200 OK`). Sysmon ID `3` registra `RuleName: Proxy` com `Image: <unknown process>` (processo ultracurto); `SIEM01` recebe `3`× **`86601` nível `3`** (`2027262`, `2034567`, `2034635`) + `67027` nível `3` (*process created*) | `WIN11-CLI01` / `KALI01` / `WEB01` / `SIEM01` |
| `09:12:39`–`09:12:53` | **Vetor 2a (DNS via `DC01`):** `10` consultas `01`..`10-<30hex>.exfil.soclab.test` via `[System.Net.Dns]::GetHostAddresses`. Todas gravadas localmente no Sysmon ID `22` (`powershell.exe`, `QueryStatus: 1460`), porém **`0` alertas no SIEM** | `WIN11-CLI01` / `SIEM01` |
| `09:14:33`–`09:14:36` | **Vetor 2b (DNS direto `KALI01`):** `6` consultas (`01`..`05` + `end.exfil.kali.lab`) via `Resolve-DnsName -Server 10.10.10.66`. `KALI01` reconstrói `SOCLAB-EXFIL-DIRETO-KALI-DADO-FICTICIO-CENARIO06-T1048-OK`; Sysmon ID `22` (`QueryStatus: 9003`) e Suricata `eve.json` (`dns` v3 `NXDOMAIN`) registram todos os eventos, mas o `SIEM01` gera **`0` alertas** | `WIN11-CLI01` / `KALI01` / `WEB01` / `SIEM01` |

### Rodada 2 — Validação ao vivo (`100570`–`100574`)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `09:50:51`–`09:50:55.764` | **Vetor 1 (PowerShell `r2_ps_pacote.zip`):** `KALI01` recebe `35.098` bytes. No SIEM disparam `2`× **`100571`** (nível `10`, `.582`/`.584`, `Dotted Quad Host ZIP` + `ZIP file exfiltration`), `1`× **`100570`** (nível `8`, `.595`, Suricata `http` `POST`) e `1`× **`100572`** (nível `8`, `.764`, Sysmon ID `3`: `powershell.exe → 10.10.10.66:8080`, latência **`1.963 ms`**) | `WIN11-CLI01` / `KALI01` / `WEB01` / `SIEM01` |
| `09:50:54`–`09:50:56.598` | **Vetor 1 (`curl.exe` `r2_curl_pacote.zip`):** `KALI01` recebe `35.098` bytes. Como o processo encerrou rápido (`<unknown process>` no Sysmon ID `3`), a camada de rede (`WEB01`) garante a detecção com `2`× **`100571`** (nível `10`, `.587`/`.590`, latência **`592 ms`**) e `1`× **`100570`** (nível `8`, `.598`, latência **`599 ms`**) | `WIN11-CLI01` / `KALI01` / `WEB01` / `SIEM01` |
| `09:50:59`–`09:52:43.614` | **Vetor 2a (DNS via `DC01`, `*.r2.soclab.test`):** chunks `01`–`04` disparam `4`× **`100573`** (nível `8`); no chunk `05` (`09:51:53.972`) dispara **`100574` (nível `12`, Crítico)**; chunks `06`–`09` disparam `4`× **`100573`** e o chunk `10` (`09:52:43.614`) dispara a 2ª **`100574` (nível `12`)** | `WIN11-CLI01` / `SIEM01` |
| `09:52:45`–`09:52:47.653` | **Vetor 2b (DNS direto `KALI01`, `*.r2.kali.lab`):** `KALI01` reconstrói `SOCLAB-R2-EXFIL-DIRETO-KALI-DADO-FICTICIO-T1048-VALIDADO` às `09:52:45`. No SIEM disparam `4`× **`100573`** (nível `8`, `.621`–`.637`, latência **`1.970 ms`**) e, no 5º chunk (`09:52:47.653`), a 3ª **`100574` (nível `12`, Crítico)** com latência ponta a ponta de **`1.986 ms`** | `WIN11-CLI01` / `KALI01` / `SIEM01` |

---

## 4. Detecção

### Comparativo antes e depois da análise heurística

| Vetor / Etapa | Rodada 1 (Baseline nativo) | Rodada 2 (Com `100570`–`100574`) | Latência ponta a ponta | Evolução observada |
|---|---|---|---|---|
| **HTTP `POST :8080` via `powershell.exe`** | Apenas `5`× `86601` (nível `3`, sem MITRE); `0` alertas Sysmon ID `3` (`92101` em `level="0"`) | `2`× **`100571` (nível `10`)** + `1`× **`100570` (nível `8`)** + `1`× **`100572` (nível `8`, Sysmon ID `3`)** | `~595 ms` (rede) · `1.963 ms` (endpoint) | Correlação simultânea rede + processo (`powershell.exe`) com MITRE `T1048.003` |
| **HTTP `POST :8080` via `curl.exe`** | Apenas `3`× `86601` (nível `3`, sem MITRE) + `67027` (nível `3`); Sysmon ID `3` registrou `<unknown process>` | `2`× **`100571` (nível `10`)** + `1`× **`100570` (nível `8`)** (`WEB01`) | **`592–599 ms`** | Suricata fecha a lacuna de processo efêmero no Sysmon ID `3` |
| **DNS Exfiltration via `DC01` (10 chunks)** | **`0` alertas** (ponto cego total; `61650` em `level="0"`) | `8`× **`100573` (nível `8`)** + **`2`× `100574` (nível `12`, Crítico)** | `~1,97 s` | Detecção agnóstica de domínio (`.r2.soclab.test`) atribuída ao `powershell.exe` |
| **DNS Exfiltration direto `KALI01` (5 chunks + `end`)** | **`0` alertas** (ponto cego total; `61650` e `86603` em `level="0"`) | `4`× **`100573` (nível `8`)** + **`1`× `100574` (nível `12`, Crítico)** | **`1.970–1.986 ms`** | Escalação automática para severidade crítica no momento da reconstrução no `KALI01` |

### Regras de análise heurística criadas ([`t1048_exfiltration_rules.xml`](../detections/wazuh/t1048_exfiltration_rules.xml))

1. **`100570` (nível `8`, `T1048`, `T1048.003` — Rede / Suricata `http` `86602`):** herda da `86602` (`level="0"`) e alerta `POST`/`PUT` para destino em **IP literal** (*dotted-quad* `^\d{1,3}(\.\d{1,3}){3}$`) feito por clientes CLI/script (`PowerShell`, `curl/`, `Wget/`, `python-`, `BITS`, `CertUtil`, `Go-http-client`), independentemente de existir assinatura ET Open.
2. **`100571` (nível `10`, `T1048`, `T1048.003` — Rede / Suricata `alert` `86601`):** promove assinaturas explícitas de exfiltração e transferência para IP direto (`file exfiltration`, `Dotted Quad Host ZIP`, `curl User-Agent to Dotted Quad` — `sid:2035478`, `2027262` e `2034567`) de nível `3` sem MITRE para nível `10` com `T1048.003`.
3. **`100572` (nível `8`, `T1048`, `T1048.003`, `T1059.001` — Endpoint / Sysmon ID `3`):** herda explicitamente de **`<if_sid>61605, 92101</if_sid>`** (contornando o silenciamento da `92101` em `level="0"` para `powershell.exe` + `tcp`) e detecta conexões TCP de saída (`initiated=true`) de `powershell`, `pwsh`, `curl`, `certutil` ou `bitsadmin` para portas web/alternativas (`80`, `443`, `8000`, `8080`, `8443`, `8888`, `9000`, `9001`, `4444`), excluindo loopback — cobrindo inclusive tráfego **HTTPS**, onde o IDS de rede fica cego ao payload.
4. **`100573` (nível `8`, `T1048`, `T1048.003` — Endpoint / Sysmon ID `22`):** herda da `61650` (`level="0"`) e detecta consultas DNS cujo primeiro rótulo contenha **`16+` caracteres hexadecimais consecutivos** (`(?i)^([0-9a-z]{1,4}-)?[0-9a-f]{16,}\.`), excluindo infraestrutura legítima (`_msdcs`, `.in-addr.arpa`, `.ip6.arpa`, `windowsupdate.com`, `microsoft.com`, `msftconnecttest.com`).
5. **`100574` (nível `12`, `T1048`, `T1048.003` — Correlação heurística de rajada DNS):** agrega `frequency="5"` ocorrências de `100573` em `timeframe="60"` segundos com `<same_field>win.eventdata.image</same_field>` e `<different_field>win.eventdata.queryName</different_field>`, escalando automaticamente para severidade crítica ao identificar exfiltração DNS em andamento por um mesmo processo.

---

## 5. Análise

### 5.1 Defesa em profundidade na prática: o que se perde sem Sysmon vs. sem Suricata
Os testes ao vivo demonstraram de forma concreta por que **endpoint e rede são complementares**:
- **Sem Sysmon:** perderíamos a atribuição **processo ↔ conexão** (`ID 3`, única camada que enxerga quem abriu o socket quando o adversário usa **HTTPS/TLS** ou falsifica o `User-Agent`) e a atribuição **processo ↔ consulta DNS** (`ID 22`, que amarrou todas as `16` queries DNS ao `powershell.exe` mesmo no Vetor 2a via `DC01`, além de sobreviver a DNS-over-HTTPS no endpoint).
- **Sem Suricata:** perderíamos toda a visibilidade da camada de aplicação (método `POST`, URI `/upload/r2_ps_pacote.zip`, assinatura `ET HUNTING ZIP file exfiltration`), a monitoração de dispositivos sem agente (como o próprio `KALI01`) e — **prova empírica direta da Rodada 2** — **todo o upload via `curl.exe`**, cujo processo terminou tão rápido que o Sysmon ID `3` registrou `Image: <unknown process>`, fazendo com que apenas `100570` e `100571` (`WEB01`) detectassem o envio em `592–599 ms`.

### 5.2 Achados técnicos de engenharia de detecção (inspeção dos JSONs reais)
Três descobertas feitas diretamente sobre os logs reais da Rodada 1 evitaram regras quebradas na Rodada 2:
1. **Regra nativa `92101` (`level="0"`) silenciando `powershell.exe` no Sysmon ID `3`:** exatamente como ocorrido com a `92651` no Cenário 03 (`T1558.003`), uma regra customizada herdando apenas de `61605` não capturaria `powershell.exe` sobre TCP porque `92101` sequestra o evento primeiro. Herdar de `<if_sid>61605, 92101</if_sid>` resolveu o problema na origem.
2. **`http.length` no Suricata `eve.json` mede o corpo da resposta, não do upload:** na Rodada 1, embora o cliente tenha enviado `35.098` bytes no `POST`, `http.length` registrou `3` (referente ao `"OK\n"` devolvido pelo receptor). Evitar filtrar por `http.length` grande impediu um falso negativo imediato.
3. **Suricata `8.0.3` utiliza formato DNS `version: 3` (`dns.queries[0].rrname`):** consultas que buscavam `.dns.rrname` no topo do objeto retornaram vazio (`-`) até a inspeção direta do JSON revelar o array `dns.queries[]`.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto observado |
|---|---|---|
| IP de destino (adversário) | `10.10.10.66` | Receptor HTTP (`8080/tcp`) e receptor DNS (`53/udp`) no `KALI01` |
| Origem interna comprometida | `10.10.10.100` (`WIN11-CLI01`) | Processo `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` e `curl.exe` (`SOCLAB\Administrator`) |
| Artefatos de staging (removidos na limpeza) | `C:\Temp\soclab-exfil\dados_ficticios.txt` (`93.789` B) · `pacote_ficticio.zip` (`35.098` B) | Arquivo 100% fictício usado para simular *staging* (`T1074`/`T1560`) |
| URIs e *User-Agents* HTTP `POST` | `/upload/ps_pacote.zip`, `/upload/curl_pacote.zip`, `/upload/r2_ps_pacote.zip`, `/upload/r2_curl_pacote.zip` | `WindowsPowerShell/5.1.26100.6584` e `curl/8.14.1` contra IP literal `10.10.10.66:8080` |
| Assinaturas Suricata ET Open | `sid:2035478` (*ZIP file exfiltration over raw TCP*) · `sid:2027262` (*Dotted Quad Host ZIP*) · `sid:2034567` (*curl to Dotted Quad*) · `sid:2034635` (*Python BaseHTTP*) | Disparadas na `WEB01` em `< 600 ms` nas duas rodadas |
| Padrão de consultas DNS exfiltradas | `01-534f434c...exfil.soclab.test` / `.exfil.kali.lab` (R1) · `01-534f434c...r2.soclab.test` / `.r2.kali.lab` (R2) | Rótulos hexadecimais de `18`–`30` caracteres em rajada a partir de `powershell.exe` |

---

## 7. Artefatos entregues e referências operacionais

- **Contexto na Kill Chain do laboratório:** consulte a visão completa da cadeia de ataque no [`README.md`](../README.md#contexto-operacional-caminho-e-objetivo-do-atacante-na-kill-chain).
- **Playbook de investigação de IP desconhecido, contenção e hardening (*egress filtering* / DNS):** consolidado em [`docs/playbook-investigacao-resposta.md`](../docs/playbook-investigacao-resposta.md).
- **Higiene pós-teste no lab:** removidos `C:\Temp\soclab-exfil` (`WIN11-CLI01`) e `/tmp/exfil_*.py` / `/tmp/exfil_rx_*.bin` (`KALI01`), com snapshots `fase3-t1048-ok` criados com as VMs desligadas.
- **Artefatos de detecção entregues:**
  - [`detections/wazuh/t1048_exfiltration_rules.xml`](../detections/wazuh/t1048_exfiltration_rules.xml) (regras heurísticas `100570`–`100574`)
  - Guia atualizado em [`detections/wazuh/README.md`](../detections/wazuh/README.md)

---

## 8. Evidências

![Pré-voo no SIEM01 auditando agentes ativos e ruleset nativo para T1048, Sysmon 3/22 e Suricata](../evidence/t1048/fase3-siem01-preflight-ruleset-t1048.png)
*Evidência 1 (Pré-voo — `SIEM01`): agentes `WIN11-CLI01`, `DC01` e `WEB01` ativos e comprovação de que o ruleset nativo do Wazuh `4.14.10` só possui `T1048` para Amazon Security Lake, deixando `86602`/`86603` e `sysmon_event_22` sem detecção.*

![Pré-voo na WEB01 confirmando tipos ativos no eve-log do Suricata 8.0.3](../evidence/t1048/fase3-web01-preflight-suricata-types.png)
*Evidência 2 (Pré-voo — `WEB01`): confirmação de `alert`, `http` (`extended: yes`), `dns` e `files` ativos no `eve-log` do Suricata `8.0.3`, sem `flow` nem `stats`.*

![Rodada 1 na WIN11-CLI01 com staging de pacote_ficticio.zip, Vetor 1 HTTP POST e Vetor 2a DNS via DC01](../evidence/t1048/fase3-win11-r1-staging-http-dns-dc01.png)
*Evidência 3 (Rodada 1 — `WIN11-CLI01`): criação do arquivo fictício (`93.789` B → `.zip` `35.098` B), uploads HTTP `POST` (`powershell.exe` e `curl.exe`, ambos `200 OK`) e disparo das `10` queries DNS do Vetor 2a via `DC01`.*

![Rodada 1 no KALI01 recebendo os uploads HTTP POST de 35.098 bytes](../evidence/t1048/fase3-kali01-r1-listeners-http-recebido.png)
*Evidência 4 (Rodada 1 — `KALI01`): receptores Python ativos em `:8080/tcp` e `:53/udp`, confirmando recepção íntegra de `35.098` bytes enviados via `WindowsPowerShell/5.1` e `curl/8.14.1`.*

![Rodada 1 na WIN11-CLI01 executando Vetor 2b de DNS direto para o KALI01](../evidence/t1048/fase3-win11-r1-vetor2b-dns-direto-kali.png)
*Evidência 5 (Rodada 1 — `WIN11-CLI01`): envio das `6` consultas DNS codificadas em hexadecimal (`01`..`05` + `end.exfil.kali.lab`) diretamente contra `10.10.10.66:53`.*

![Rodada 1 no KALI01 reconstruindo ao vivo a string exfiltrada via DNS](../evidence/t1048/fase3-kali01-r1-dns-reconstruido.png)
*Evidência 6 (Rodada 1 — `KALI01`): reconstrução integral ao vivo da mensagem fictícia `SOCLAB-EXFIL-DIRETO-KALI-DADO-FICTICIO-CENARIO06-T1048-OK` a partir das consultas DNS.*

![Rodada 1 no SIEM01 mostrando alertas baseline limitados a 86601 nível 3 sem MITRE e zero alertas DNS](../evidence/t1048/fase3-siem01-r1-baseline-alerts.png)
*Evidência 7 (Rodada 1 — `SIEM01` baseline): apenas `8`× `86601` (nível `3`, sem MITRE) + `67027` (nível `3`); **`0` alertas** de Sysmon ID `3` e **`0` alertas** para as `16` consultas de exfiltração DNS.*

![Rodada 1 no SIEM01 detalhando signature_id dos 8 alertas 86601 do Suricata](../evidence/t1048/fase3-siem01-r1-86601-signature-ids.png)
*Evidência 8 (Rodada 1 — `SIEM01`): identificação exata dos `signature_id` ET Open (`2027262`, `2035478`, `2033355`, `2071744`, `2034635`, `2034567`) subnotificados em nível `3`.*

![Rodada 1 na WIN11-CLI01 com Sysmon Event ID 3 mostrando powershell.exe e unknown process](../evidence/t1048/fase3-win11-r1-sysmon-id3-http.png)
*Evidência 9 (Rodada 1 — `WIN11-CLI01` local): Sysmon Event ID `3` comprovando `powershell.exe → 10.10.10.66:8080` e o fenômeno de processo efêmero (`Image: <unknown process>`) no `curl.exe`.*

![Rodada 1 na WIN11-CLI01 com Sysmon Event ID 22 registrando todas as 16 consultas DNS](../evidence/t1048/fase3-win11-r1-sysmon-id22-dns.png)
*Evidência 10 (Rodada 1 — `WIN11-CLI01` local): Sysmon Event ID `22` atribuindo todas as `16` consultas (`10`× `exfil.soclab.test` `QueryStatus: 1460` + `6`× `exfil.kali.lab` `QueryStatus: 9003`) ao `powershell.exe`.*

![Rodada 1 na WEB01 mostrando DNS v3 do Suricata 8.0.3 para exfil.kali.lab sem event_type alert](../evidence/t1048/fase3-web01-r1-suricata-dns-v3.png)
*Evidência 11 (Rodada 1 — `WEB01`): confirmação de que o Suricata `8.0.3` registrou os `6` pares `request`/`response` (`NXDOMAIN`) de `exfil.kali.lab` em formato DNS v3 (`dns.queries[0].rrname`), sem gerar `event_type: "alert"`.*

![Rodada 2 no KALI01 recebendo os POSTs r2 e reconstruindo o novo payload DNS](../evidence/t1048/fase3-kali01-r2-http-dns-recebidos.png)
*Evidência 12 (Rodada 2 — `KALI01`): confirmação da execução completa da Rodada 2 (`r2_ps_pacote.zip`, `r2_curl_pacote.zip` e reconstrução de `SOCLAB-R2-EXFIL-DIRETO-KALI-DADO-FICTICIO-T1048-VALIDADO` usando domínios `.r2.*`).*

![Wazuh Dashboard na Rodada 2 exibindo os 22 alertas customizados 100570 a 100574](../evidence/t1048/fase3-siem01-r2-dashboard-100570-100574.png)
*Evidência 13 (Rodada 2 — Wazuh Dashboard): visão completa dos `22` alertas de análise heurística (`100570`–`100574`, níveis `8`, `10` e `12`) abrangendo `WEB01` e `WIN11-CLI01`, com `0` falsos positivos.*

![Rodada 2 no SIEM01 listando os 22 alertas 100570 a 100574 com MITRE T1048 e T1048.003](../evidence/t1048/fase3-siem01-r2-alerts-100570-100574.png)
*Evidência 14 (Rodada 2 — `SIEM01` CLI): detalhamento linha a linha dos `22` alertas customizados (`2`× `100570`, `4`× `100571`, `1`× `100572`, `12`× `100573`, `3`× `100574`) mapeados em `T1048,T1048.003`.*

![Medição de latência ponta a ponta das 5 regras 100570 a 100574 na Rodada 2](../evidence/t1048/fase3-siem01-r2-latencia-100570-100574.png)
*Evidência 15 (Rodada 2 — `SIEM01`): comparação `siem_ts` vs. `src_ts` confirmando latências ponta a ponta de **`592–599 ms`** na rede (`WEB01`, `100570`/`100571`) e **`1.963–1.986 ms`** no endpoint (`WIN11-CLI01`, `100572`–`100574`).*

*(As capturas da execução em PowerShell da Rodada 2 na `WIN11-CLI01` também estão arquivadas em [`evidence/t1048/`](../evidence/t1048/).)*

---

## 9. Lições aprendidas

- **Ausência de alerta no SIEM não significa ausência de exfiltração:** no baseline, a exfiltração DNS completou a reconstrução da string no `KALI01` com **`0` alertas**, e a exfiltração HTTP de um `.zip` ficou enterrada em nível `3` sem MITRE — reforçando que regras nativas de SIEM exigem auditoria pré-voo e cobertura customizada por **análise heurística**.
- **Defesa em profundidade real entre Sysmon e Suricata:** o `curl.exe` encerrou tão rápido que produziu `Image: <unknown process>` no Sysmon ID `3`, sendo capturado exclusivamente pelas regras de rede (`100570`/`100571` em `592–599 ms`); por outro lado, o Sysmon ID `22` (`100573`/`100574`) e o ID `3` (`100572`) garantiram atribuição exata ao `powershell.exe` inclusive nas consultas enviadas ao `DC01` (e sobreviveriam a criptografia HTTPS).
- **Sempre inspecionar o JSON real e a árvore de herança de regras antes de codificar detecções:** verificar `0810-sysmon_id_3.xml` revelou o silenciamento da `92101` (`level="0"`), evitando um falso negativo na `100572`; inspecionar o `eve.json` real do Suricata `8.0.3` evitou depender de `http.length` (que registra o tamanho da resposta HTTP) e expôs a estrutura DNS `version: 3` (`dns.queries[0].rrname`).
- **Detecção comportamental independente de IOCs fixos:** trocar `*.exfil.*` por `*.r2.*` na Rodada 2 validou que o critério heurístico de comprimento hexadecimal (`16+` hex chars + correlação de `5+` subdomínios distintos em `60 s` pelo mesmo processo) detecta a técnica em si — não uma palavra-chave de teste.
