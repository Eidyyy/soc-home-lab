# Cenário 03: Kerberoasting contra conta de serviço (`T1558.003` — `svc.backup`)

| Campo | Valor |
|---|---|
| Data das execuções | `2026-12-09` (Rodada 1 — Baseline nativo; Rodada 2 — Validação ao vivo das regras `100540`/`100541` + telemetria Suricata) |
| Técnicas (MITRE ATT&CK) | `T1558`: Steal or Forge Kerberos Tickets · `T1558.003`: Kerberoasting (Tática: Credential Access) |
| Origem | `KALI01` (`10.10.10.66`, autenticando como conta padrão `ana.silva@soclab.local`) |
| Alvo | `DC01` (`10.10.10.10` — LDAP `389/tcp`, KDC/Kerberos `88/tcp`) · Conta de serviço alvo: `svc.backup` (SPN `MSSQLSvc/dc01.soclab.local:1433`) |
| Método de detecção | Event ID `4769` no `DC01` + **análise heurística** customizada no Wazuh (`100540` nível `10` e `100541` nível `12`) + correlação de telemetria de rede (`ldap`/`krb5` no Suricata `8.0.3` da `WEB01`) |
| Severidade avaliada | **Alta / Crítica** (extração de ticket TGS cifrado com RC4-HMAC `0x17` de conta de serviço para tentativa de quebra offline, sem gerar `4625` nem bloqueio de conta) |
| Status do cenário | **Concluído** (Rodadas 1 e 2 executadas; regras `100540` e `100541` validadas ao vivo) |

---

## 1. Resumo

Foi simulado um cenário *assumed breach* de **Kerberoasting (`T1558.003`)** a partir da conta comum `ana.silva` (departamento de RH, sem privilégios administrativos) contra a conta de serviço **`svc.backup`** no controlador de domínio `DC01`. O objetivo foi medir a visibilidade nativa do Windows Server 2022, do Wazuh `4.14.10` e do Suricata `8.0.3`, expor pontos cegos reais e implementar detecção baseada em **análise heurística**:

1. **Pré-voo e preparação realista:** confirmada a auditoria de Kerberos no `DC01` (`Kerberos Service Ticket Operations: Success` e `Kerberos Authentication Service: Success`), relógios sincronizados em `UTC-3` em todas as VMs e cadastrado o SPN `MSSQLSvc/dc01.soclab.local:1433` na conta `svc.backup` via interface gráfica (ADUC → *Attribute Editor*).
2. **Rodada 1 — Baseline nativo (ponto cego crítico descoberto no Wazuh `4.14.10`):** o `DC01` registrou corretamente o **Event ID `4769`** com `ServiceName = svc.backup`, `TicketEncryptionType = 0x17` (RC4-HMAC), `Status = 0x0` e `IpAddress = ::ffff:10.10.10.66`. No entanto, **nenhum alerta `4769` do ataque apareceu no Wazuh Dashboard nem no `alerts.json`**. A investigação do ruleset nativo comprovou a causa raiz:
   - O ruleset padrão do Wazuh `4.14.10` não possui nenhuma regra para `T1558` nem para `ticketEncryptionType` (`grep` vazio em `/var/ossec/ruleset/rules/`).
   - O `4769` cai inicialmente na regra genérica `60106` (nível `3`, *Windows Logon Success*), mas para pedidos remotos contendo padrão IPv4 (`::ffff:10.10.10.66`), a regra nativa **`92651`** (`0840-win_event_channel.xml`, **`level="0"`**) **sequestra e silencia completamente o evento**, pois não restringe `<field name="win.system.eventID">^4624$</field>`. Apenas os 29 eventos `4769` locais (`ipAddress = ::1`) apareceram no `alerts.json`.
   - O único vestígio visível no SIEM durante a Rodada 1 foi a regra `92652` (nível `6`, logon NTLM `4624` da consulta LDAP prévia).
3. **Rodada 2 — Detecção ao vivo com análise heurística (`100540` e `100541`) + telemetria de rede (`WEB01`):** criadas duas regras customizadas herdando de `<if_sid>60106, 92651</if_sid>` em [`detections/wazuh/t1558_kerberoasting_rules.xml`](../detections/wazuh/t1558_kerberoasting_rules.xml). Em 4 execuções consecutivas (intervalo `11:21:03`–`11:21:23`):
   - A regra **`100540` (nível `10`, `T1558`, `T1558.003`)** disparou imediatamente nas execuções 1, 2 e 4, com **latência ponta a ponta de `860 ms`** (`DC01` `systemTime` → `SIEM01` `timestamp`) e **0 falsos positivos** sobre contas de máquina (`DC01$`, `krbtgt`, `0x12`).
   - Na 3ª execução dentro de 120 s, a correlação heurística **`100541` (nível `12`, `T1558`, `T1558.003`)** escalou automaticamente o incidente para severidade crítica.
   - Em paralelo, o **Suricata `8.0.3`** na `WEB01` (em modo promíscuo na `VMnet2`) registrou fielmente cada par `ldap` (`389/tcp`) + `krb5` (`88/tcp`, `KRB_TGS_REP`) no `eve.json` ~388–706 ms antes dos alertas no SIEM, mas gerou **`0` eventos `event_type: "alert"`** (sem assinatura ET Open disparada para Kerberoasting).

---

## 2. Pré-voo e desenho dos testes

Antes da Rodada 1, foram verificados os pré-requisitos operacionais no `DC01`, `SIEM01`, `KALI01` e (antes da Rodada 2) na `WEB01`:
- **Sincronização de relógio:** todas as VMs validadas em `UTC-3` (`E. South America Standard Time` no `DC01`; `America/Sao_Paulo` no `SIEM01`, `KALI01` e `WEB01`).
- **Auditoria de Kerberos no `DC01`:** `auditpol /get /category:"Account Logon"` confirmou `Kerberos Service Ticket Operations = Success`, `Kerberos Authentication Service = Success` e `Credential Validation = Success` (sem auditoria de `Failure`, observação registrada para endurecimento).
- **Configuração da conta alvo `svc.backup`:** `Get-ADUser svc.backup -Properties ServicePrincipalName, msDS-SupportedEncryptionTypes` mostrou inicialmente `ServicePrincipalName = {}` e `msDS-SupportedEncryptionTypes` vazio (condição comum em contas de serviço legadas sem AES forçado). O SPN **`MSSQLSvc/dc01.soclab.local:1433`** foi adicionado pela GUI (ADUC → *View → Advanced Features* → *Attribute Editor*) e confirmado via `setspn -L svc.backup`.
- **Levantamento do ruleset nativo (`SIEM01`):**
  - `grep -rn "4769" /var/ossec/ruleset/rules/` mostrou apenas `60106` (nível `3`, sucesso) e `60131` (nível `5`, falha) em `0580-win-security_rules.xml`.
  - `grep -rn "T1558\|ticketEncryptionType" /var/ossec/ruleset/rules/` retornou **0 ocorrências**.

### Escopo controlado das rodadas

| Rodada | Horário (UTC-3) | Estado do SIEM / Rede | Execuções | Objetivo |
|---|---|---|---|---|
| **Rodada 1 (Baseline)** | `10:42:34`–`10:43:01` *(+ testes de ajuste entre `10:26` e `10:40`)* | Regras nativas do Wazuh `4.14.10`; `WEB01` desligada | 1 rodada formal (após 8 testes prévios) | Medir telemetria nativa do `DC01` (`4769`) e cobertura padrão do Wazuh |
| **Rodada 2 (Pós-regras)** | `11:21:03`–`11:21:32` | Regras heurísticas `100540` e `100541` ativas no `SIEM01`; `WEB01` ligada com Suricata `8.0.3` | 4 execuções seguidas em ~20 s | Validar ao vivo `100540` (nível `10`), `100541` (nível `12`), latência, ausência de FPs e visibilidade do Suricata |

### Comandos defensivos de verificação utilizados

```powershell
# DC01 — pré-voo: relógio, política efetiva de auditoria Kerberos e estado da conta svc.backup
Get-Date; (Get-TimeZone).Id
auditpol /get /category:"Account Logon"
Get-ADUser svc.backup -Properties ServicePrincipalName, msDS-SupportedEncryptionTypes, PasswordLastSet, Enabled |
  Select-Object SamAccountName, Enabled, PasswordLastSet, ServicePrincipalName, msDS-SupportedEncryptionTypes
setspn -L svc.backup

# DC01 — inspecionar Event ID 4769 estruturado via XML (TicketEncryptionType, ServiceName, SourceIP)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769} -MaxEvents 15 |
  ForEach-Object {
    $xml = [xml]$_.ToXml()
    $d = @{}
    $xml.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [PSCustomObject]@{
      Time     = $_.TimeCreated
      User     = $d['TargetUserName']
      Service  = $d['ServiceName']
      EncType  = $d['TicketEncryptionType']
      Options  = $d['TicketOptions']
      Status   = $d['Status']
      SourceIP = $d['IpAddress']
    }
  } | Format-Table -AutoSize
```

```bash
# SIEM01 — auditoria do ruleset nativo para 4769, T1558 e filhas de 60106/92651
grep -rn "4769" /var/ossec/ruleset/rules/
grep -rn "T1558\|ticketEncryptionType" /var/ossec/ruleset/rules/
grep -rn -B 2 -A 8 "<if_sid>60106</if_sid>" /var/ossec/ruleset/rules/
grep -rn -B 2 -A 6 "<if_sid>92651</if_sid>" /var/ossec/ruleset/rules/

# SIEM01 — verificar alertas 100540/100541 e medir latência (systemTime vs timestamp)
sudo grep -E '"id":"100540"|"id":"100541"' /var/ossec/logs/alerts/alerts.json | \
  jq -r '[.timestamp, .agent.name, .rule.id, .rule.level, ((.rule.mitre.id // ["-"]) | join(",")), .rule.description] | @tsv'

sudo grep '"id":"100540"' /var/ossec/logs/alerts/alerts.json | tail -n 1 | \
  jq '{timestamp, rule: {id: .rule.id, level: .rule.level, mitre: .rule.mitre, description: .rule.description}, systemTime: .data.win.system.systemTime, eventdata: .data.win.eventdata}'

# WEB01 — verificar telemetria de rede do Suricata na janela da Rodada 2 (excluindo DNS)
sudo grep '"10.10.10.66"' /var/log/suricata/eve.json | grep '2026-12-09T11:21:' | \
  jq -r 'select(.event_type != "dns") | [.timestamp, .event_type, .src_ip, .dest_ip, (.dest_port // "-"), (.alert.signature // .krb5.msg_type // .krb5.encryption // .app_proto // "-")] | @tsv'
```

---

## 3. Linha do tempo (`2026-12-09`, UTC-3)

### Preparação e Rodada 1 — Baseline nativo

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `09:43:14` | Pré-voo no `DC01`: relógio confirmado (`UTC-3`), auditoria `Kerberos Service Ticket Operations: Success` ativa e `svc.backup` sem SPN | `DC01` |
| `09:53:15` | SPN `MSSQLSvc/dc01.soclab.local:1433` adicionado em `svc.backup` via ADUC (*Attribute Editor*) e confirmado com `setspn -L svc.backup` | `DC01` |
| `10:26:56`–`10:40:40` | Testes prévios a partir do `KALI01` (`10.10.10.66`) geram 8 eventos `4769` com `Service = svc.backup` e `EncType = 0x17` no `DC01` — **0 alertas gerados no `SIEM01`** | `DC01` / `SIEM01` |
| `10:42:34` | Início formal da Rodada 1 registrado no `KALI01` (`rodada1-kerberoast.txt`) | `KALI01` |
| `10:42:51` | `DC01` registra **Event ID `4769`**: `ana.silva@SOCLAB.LOCAL` → `svc.backup`, `TicketEncryptionType = 0x17` (RC4), `TicketOptions = 0x40810010`, `Status = 0x0`, `IpAddress = ::ffff:10.10.10.66`; `KALI01` recebe o TGS cifrado (`$krb5tgs$23$*svc.backup$SOCLAB.LOCAL$...`) | `DC01` / `KALI01` |
| `10:42:51.793`–`.839` | `SIEM01` registra apenas `60137` (logoff `4634`) e **`92652`** (nível `6`, logon NTLM `4624` da `ana.silva` durante a consulta LDAP) — **o Event ID `4769` remoto é silenciado pela regra `92651` (`level="0"`)** | `SIEM01` (`alerts.json`) |
| `10:43:01` | Fim formal da Rodada 1 registrado no `KALI01` | `KALI01` |

### Deploy das regras heurísticas e Rodada 2 — Validação ao vivo (`100540` / `100541` + Suricata)

| Horário (UTC-3) | Evento | Fonte |
|---|---|---|
| `11:05:42` | Deploy de `/var/ossec/etc/rules/t1558_kerberoasting_rules.xml` (`100540` e `100541`) no `SIEM01`; sintaxe aprovada em `wazuh-analysisd -t` e `wazuh-manager` `active` | `SIEM01` |
| `11:06:45` | `WEB01` inicializada com relógio sincronizado (`UTC-3`) e Suricata `8.0.3` ativo na `VMnet2` | `WEB01` |
| `11:21:03.975`–`11:21:04.006` | **Execução 1 (rede):** Suricata registra 2 eventos `ldap` (`:389`) seguidos de `krb5` (`:88`, `KRB_TGS_REP`) de `10.10.10.66 → 10.10.10.10` (`0` alertas IDS) | `WEB01` (`eve.json`) |
| `11:21:04.379`–`.394` | **Execução 1 (SIEM):** `92652` (NTLM `4624`) às `.379` e disparo imediato da **`100540` (nível `10`, `T1558,T1558.003`)** às `.394` (+15 ms após `92652`; ~388 ms após `KRB_TGS_REP`) | `DC01` / `SIEM01` |
| `11:21:10.384`–`11:21:11.035` | **Execução 2:** `ldap` + `krb5` (`KRB_TGS_REP`) na `WEB01` às `11:21:10.402` → `92652` às `11:21:11.022` e **`100540` (nível `10`)** às `11:21:11.035` | `WEB01` / `DC01` / `SIEM01` |
| `11:21:16.320`–`11:21:17.019` | **Execução 3 (correlação):** `ldap` + `krb5` (`KRB_TGS_REP`) na `WEB01` às `11:21:16.356` → `92652` às `11:21:17.003` e **disparo da `100541` (nível `12`, `T1558,T1558.003`)** às `11:21:17.019` (3ª requisição TGS RC4 em < 120 s) | `WEB01` / `DC01` / `SIEM01` |
| `11:21:22.205`–`11:21:23.065` | **Execução 4 (medição de latência):** `DC01` gera `4769` às `14:21:22.2049325Z` (`11:21:22.205-0300`), `WEB01` vê `ldap` + `KRB_TGS_REP` às `11:21:22.358`, e `SIEM01` alerta **`100540` (nível `10`)** às `11:21:23.065` (**latência ponta a ponta: `860 ms`**) | `DC01` / `WEB01` / `SIEM01` |
| `11:21:32` | Fim formal da Rodada 2 registrado no `KALI01` (`rodada2-kerberoast.txt`) | `KALI01` |

---

## 4. Detecção

### Comparativo entre camadas e antes/depois da análise heurística

| Camada / Rodada | Fonte de log | O que foi registrado | Alerta no Wazuh | Lacuna identificada | Correção aplicada |
|---|---|---|---|---|---|
| **Endpoint AD — Rodada 1** | Windows Security (`DC01`, Event ID `4769`) | `ana.silva@SOCLAB.LOCAL` → `svc.backup`, `EncType = 0x17`, `Status = 0x0`, `::ffff:10.10.10.66` | **Nenhum alerta `4769`** (apenas `92652` nível `6` do logon NTLM `4624` do LDAP) | Regra nativa `92651` (`level="0"`) sequestra e silencia todo `4769` remoto; zero regras nativas para `T1558`/`0x17` | Regras customizadas `100540` e `100541` herdando de `<if_sid>60106, 92651</if_sid>` |
| **Endpoint AD — Rodada 2** | Windows Security (`DC01`, Event ID `4769`) | 4 eventos `4769` (`0x17`) para `svc.backup` | **`3` × `100540` (nível `10`)** + **`1` × `100541` (nível `12`)**, MITRE `T1558`/`T1558.003`, latência **`860 ms`**, **0 FPs** | Cobertura focada em RC4 (`0x17`); Kerberoasting via AES (`0x12`) exige baseline de contas/serviços (detalhado na Seção 5.3) | Validadas ao vivo no `DC01` / `SIEM01` |
| **Rede IDS — Rodada 2** | Suricata `8.0.3` (`WEB01`, `/var/log/suricata/eve.json`, modo promíscuo) | 4 sequências exatas de `ldap` (`:389`) + `krb5` (`:88`, `KRB_TGS_REP`) | **`0` alertas Suricata** (`event_type: "alert"` vazio na janela) | Ruleset ET Open não disparou assinatura de alerta para Kerberoasting; eventos `krb5`/`ldap` ficam apenas como telemetria de protocolo | Correlacionado como evidência *cross-source*; gancho futuro para regra customizada em `event_type: "krb5"` (`rc4-hmac`) |

### Regras de análise heurística criadas ([`t1558_kerberoasting_rules.xml`](../detections/wazuh/t1558_kerberoasting_rules.xml))

1. **`100540` (nível `10`, `T1558`, `T1558.003`):**
   - Herda de **`<if_sid>60106, 92651</if_sid>`** para capturar tanto pedidos remotos (engolidos pela `92651`) quanto pedidos locais (`60106`).
   - Filtra `win.system.eventID = ^4769$`, `win.eventdata.ticketEncryptionType = ^0x17$` (RC4-HMAC) e `win.eventdata.status = ^0x0$` (sucesso).
   - Exclui ruído legítimo de infraestrutura com `negate="yes"`: `serviceName` terminado em `$` ou igual a `krbtgt` (`(?i)\$$|^krbtgt$`) e `targetUserName` de conta de computador (`\$`).
2. **`100541` (nível `12`, `T1558`, `T1558.003`, `frequency="3"`, `timeframe="120"`):**
   - Correlação sobre `<if_matched_sid>100540</if_matched_sid>` agrupando por `<same_field>win.eventdata.targetUserName</same_field>` e `<same_field>win.eventdata.ipAddress</same_field>`, elevando para severidade crítica quando há 3 ou mais requisições TGS RC4 suspeitas em 2 minutos.

---

## 5. Análise

### 5.1 O ponto cego da regra nativa `92651` no Wazuh `4.14.10`
Este foi o principal achado técnico do cenário. No arquivo nativo `/var/ossec/ruleset/rules/0580-win-security_rules.xml`, a regra `60106` (nível `3`, *Windows Logon Success*) agrupa tanto `4624` quanto `4769`. Posteriormente, em `/var/ossec/ruleset/rules/0840-win_event_channel.xml`, a regra `92651` foi definida como regra-base silenciosa (`level="0"`) filha de `60106` para qualquer evento cujo `win.eventdata.ipAddress` contenha um endereço IPv4 diferente de `127.0.0.1` — com o intuito de alimentar apenas suas filhas de logon remoto (`92652` NTLM, `92653` RDP e `99920` IP malicioso).

Como a `92651` **não restringe `win.system.eventID` para `^4624$`**, todo Event ID `4769` originado pela rede (`::ffff:10.10.10.66`) casa com a `92651`, não casa com nenhuma de suas 3 filhas (`92652`/`92653`/`99920`) e **termina com `level="0"`, desaparecendo do `alerts.json` e do Dashboard**. A evidência foi definitiva: dos 29 alertas `4769` registrados no `alerts.json` antes do deploy da `100540`, **100% tinham `ipAddress = ::1`** (pedidos locais do próprio `DC01`). Além disso, uma regra customizada escrita ingenuamente apenas com `<if_sid>60106</if_sid>` falharia para ataques remotos, pois o motor do Wazuh avalia primeiro a `92651` do ruleset padrão; herdar de `<if_sid>60106, 92651</if_sid>` resolveu o problema na raiz.

### 5.2 Contraste RC4 (`0x17`) vs. AES256 (`0x12`) e comportamento do `DC01`
A consulta `Get-WinEvent` no `DC01` comprovou um contraste limpo entre atividade legítima e Kerberoasting no domínio:
- **Tráfego legítimo (`DC01$`, `krbtgt`):** todas as emissões utilizaram **`0x12` (AES256-CTS-HMAC-SHA1-96)**.
- **Kerberoasting contra `svc.backup`:** como o atributo `msDS-SupportedEncryptionTypes` da conta `svc.backup` estava vazio (padrão ao criar conta de usuário comum no AD) e o cliente solicitou o TGS, o KDC emitiu o ticket em **`0x17` (RC4-HMAC)** — refletido também no cabeçalho `$krb5tgs$23$*...` (etype `23` decimal = `0x17` hexadecimal). Isso viabiliza quebra offline muito mais rápida em GPU do que AES256 (`0x12`), além de não gerar nenhum Event ID `4625` nem disparar bloqueio de conta no AD.

### 5.3 Limitações conhecidas e evolução (AES Kerberoasting e Suricata `krb5`)
- **Kerberoasting com AES (`0x12`):** se a conta de serviço tiver `msDS-SupportedEncryptionTypes` restrito a AES ou o atacante optar por solicitar `0x12`, a regra `100540` não disparará por design (alertar todo `4769` `0x12` geraria alto volume de falsos positivos em produção). Para cobrir esse caso em ambientes maiores, a evolução natural da **análise heurística** combina uma lista de contas de serviço críticas (CDB list) com detecção comportamental de volume (um mesmo usuário solicitando TGS para `N` serviços distintos em janela curta) e correlação com consultas LDAP anômalas.
- **Camada de rede (Suricata):** embora o ruleset ET Open não tenha gerado `event_type: "alert"`, o Suricata registrou `event_type: "krb5"` (`KRB_TGS_REP`) e `event_type: "ldap"` com precisão de microssegundos. Como melhoria futura, pode-se criar regra no Wazuh sobre o próprio `eve.json` (`event_type: krb5` com `krb5.weak_encryption: true` / `rc4-hmac`) para redundância caso o agente do DC seja comprometido ou desligado.

---

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor | Contexto observado |
|---|---|---|
| IP de origem | `10.10.10.66` (`::ffff:10.10.10.66` no `4769`) | Origem (`KALI01`) das consultas LDAP (`389/tcp`) e requisições Kerberos TGS (`88/tcp`) |
| Conta solicitante | `ana.silva@SOCLAB.LOCAL` | Conta comum (OU `SOCLAB-Corp\Usuarios`, grupo `GG-RH`) solicitando ticket para serviço de banco de dados |
| Conta de serviço alvo | `svc.backup` (`SID: S-1-5-21-3367106019-941128392-990884268-1111`) | Conta de usuário com SPN `MSSQLSvc/dc01.soclab.local:1433` e `msDS-SupportedEncryptionTypes` não endurecido |
| Parâmetros do `4769` | `TicketEncryptionType: 0x17` (RC4) · `TicketOptions: 0x40810010` · `Status: 0x0` | Assinatura típica de solicitação de TGS RC4 em Kerberoasting |
| Sequência de rede | `ldap` (`389/tcp`) seguido em ~15–20 ms por `krb5` `KRB_TGS_REP` (`88/tcp`) | Capturado no `eve.json` do Suricata (`WEB01`) nas 4 execuções da Rodada 2 |

---

## 7. Resposta e recomendações

- **Contenção imediata (em ambiente real):**
  - Considerar a senha da conta de serviço **`svc.backup`** potencialmente exposta a quebra offline: **rotacionar imediatamente** a credencial da `svc.backup` por uma senha longa (25+ caracteres aleatórios) ou migrá-la para **gMSA** (*Group Managed Service Account*).
  - Investigar a estação/IP `10.10.10.66` e revogar sessões/redefinir a senha da conta comprometida **`ana.silva`** (que já tinha credencial válida para autenticar no domínio).
  - Auditar autenticações subsequentes (`4624`, `4768`, `4769`, `4672`) envolvendo `svc.backup` para verificar se a credencial já foi utilizada em movimentação lateral ou escalação de privilégios.
- **Hardening recomendado no Active Directory (`DC01`):**
  - **Migrar contas de serviço para gMSA** sempre que suportado (senhas de 120 caracteres rotacionadas automaticamente pelo AD, inviabilizando quebra offline).
  - **Desabilitar RC4 em contas de serviço e no domínio:** habilitar explicitamente AES128/AES256 em `msDS-SupportedEncryptionTypes` (ex.: valor `24` / `0x18` para AES128+AES256) e planejar a remoção de RC4-HMAC na política de tipos de criptografia Kerberos.
  - **Princípio do menor privilégio:** garantir que contas com SPN não pertençam a grupos privilegiados (como *Domain Admins*) e revisar periodicamente contas de usuário com `servicePrincipalName` preenchido.
  - **Auditoria completa:** adicionar `Failure` junto a `Success` nas subcategorias `Kerberos Service Ticket Operations` e `Kerberos Authentication Service` na `GPO-SOC-Auditoria-Avancada`.
- **Artefatos de detecção entregues:**
  - [`detections/wazuh/t1558_kerberoasting_rules.xml`](../detections/wazuh/t1558_kerberoasting_rules.xml) (regras `100540` e `100541`)
  - Guia de instalação e validação atualizado em [`detections/wazuh/README.md`](../detections/wazuh/README.md)

---

## 8. Evidências

![Pré-voo no DC01 com data, auditoria Kerberos e conta svc.backup sem SPN](../evidence/fase3/fase3-dc01-t1558-preflight-auditoria-spn.png)
*Evidência 1 (Pré-voo — `DC01`): confirmação de relógio (`UTC-3`), `Kerberos Service Ticket Operations: Success` no `auditpol` e `svc.backup` inicialmente sem SPN nem `msDS-SupportedEncryptionTypes`.*

![Configuração do SPN MSSQLSvc/dc01.soclab.local:1433 em svc.backup no ADUC](../evidence/fase3/fase3-dc01-t1558-spn-svc-backup.png)
*Evidência 2 (Preparação — `DC01` ADUC): cadastro do SPN `MSSQLSvc/dc01.soclab.local:1433` no `Attribute Editor` da conta `svc.backup` (validado posteriormente via `setspn -L svc.backup`).*

![Execução sanitizada da Rodada 1 no KALI01 com enumeração do SPN e recebimento de TGS RC4](../evidence/fase3/fase3-kali01-t1558-rodada1-kerberoast.png)
*Evidência 3 (Rodada 1 — `KALI01`, sanitizada): enumeração LDAP do SPN `MSSQLSvc/dc01.soclab.local:1433` (`svc.backup`) e recebimento do ticket `$krb5tgs$23$*...` (RC4) com senha e ciphertext redatados.*

![Eventos 4769 no DC01 via PowerShell comprovando RC4 0x17 contra svc.backup vs AES 0x12](../evidence/fase3/fase3-dc01-t1558-rodada1-4769-powershell.png)
*Evidência 4 (Rodada 1 — `DC01` PowerShell): `Get-WinEvent` filtrando Event ID `4769`, evidenciando `EncType = 0x17` (RC4) em `svc.backup` vindo de `::ffff:10.10.10.66` em contraste com `0x12` (AES256) nos pedidos legítimos de `DC01$`.*

![Wazuh Dashboard na Rodada 1 sem nenhum alerta para o Event ID 4769 remoto](../evidence/fase3/fase3-siem01-t1558-rodada1-lacuna-dashboard.png)
*Evidência 5 (Rodada 1 — `SIEM01` Dashboard): janela de `10:42:51` exibindo apenas `92652` (logon NTLM do LDAP) e `60137` (logoff), comprovando o ponto cego do `4769` remoto silenciado pela regra nativa `92651` (`level="0"`).*

![Validação ao vivo das regras 100540 e 100541 no SIEM01 via CLI](../evidence/fase3/fase3-siem01-t1558-rodada2-alertas-cli.png)
*Evidência 6 (Rodada 2 — `SIEM01` CLI): consulta em `alerts.json` confirmando `3` × `100540` (nível `10`) e `1` × `100541` (nível `12`, na 3ª execução às `11:21:17.019`), todos mapeados para `T1558,T1558.003`.*

![JSON completo do alerta 100540 com MITRE ATT&CK e latência de 860 ms](../evidence/fase3/fase3-siem01-t1558-rodada2-alerta-json.png)
*Evidência 7 (Rodada 2 — `SIEM01` JSON): payload completo da regra `100540` mostrando enriquecimento MITRE (`Credential Access` / `Kerberoasting`), todos os campos `eventdata` (`0x17`, `svc.backup`, `::ffff:10.10.10.66`) e latência de **`860 ms`** (`systemTime` `14:21:22.205Z` → `timestamp` `11:21:23.065-0300`).*

![Wazuh Dashboard na Rodada 2 exibindo alertas 100540 nível 10 e 100541 nível 12 ao vivo](../evidence/fase3/fase3-siem01-t1558-rodada2-dashboard.png)
*Evidência 8 (Rodada 2 — `SIEM01` Dashboard): visão do analista SOC exibindo a sequência em tempo real `92652` → `100540` (nível `10`) → `100541` (nível `12`).*

![Telemetria de rede do Suricata na WEB01 mostrando pares LDAP e KRB_TGS_REP na Rodada 2](../evidence/fase3/fase3-web01-t1558-rodada2-suricata-krb5.png)
*Evidência 9 (Rodada 2 — `WEB01` Suricata): consulta ao `eve.json` às `11:21` registrando as 4 sequências `ldap` (`389/tcp`) + `krb5` `KRB_TGS_REP` (`88/tcp`) entre `10.10.10.66` e `10.10.10.10`, com `0` eventos `alert`.*

---

## 9. Lições aprendidas

- **Testar no lab descobre bugs silenciosos do SIEM:** sem validar ao vivo, assumir que "o `4769` cai na `60106`, então basta herdar de `60106`" teria criado uma regra completamente cega a ataques vindos pela rede por causa da regra nativa `92651` (`level="0"`). Investigar o ruleset inteiro com `grep` antes e depois do teste é indispensável.
- **Kerberoasting não gera `4625` nem bloqueia conta:** diferente do Cenário 02 (`T1110`), todo o ataque acontece com credenciais válidas e pedidos TGS bem-sucedidos (`Status: 0x0`). Se o SOC monitora apenas falhas de logon, um atacante extrai tickets de serviço sem disparar um único alerta.
- **Telemetria de protocolo ≠ alerta IDS:** o Suricata (`WEB01`) enxergou perfeitamente o `ldap` e o `KRB_TGS_REP` na rede, mas o ruleset ET Open não gerou alerta — reforçando que defesa em profundidade exige correlação entre endpoint/DC (`4769` com **análise heurística** `100540`/`100541`) e rede.
- **Higiene operacional também faz parte da rotina SOC:** durante o lab, passar a senha na linha de comando na Rodada 1 expôs a credencial no print e no histórico; na Rodada 2 o uso de prompt interativo evitou a exposição, e as evidências publicáveis foram sanitizadas antes de entrar no repositório.
