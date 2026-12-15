# SOC Home Lab: detecção de ataques em Active Directory com Wazuh, Sysmon e Suricata

Laboratório de Blue Team / SOC montado do zero em VMware Workstation: uma rede corporativa fictícia com Active Directory (`soclab.local`), telemetria centralizada em um SIEM (Wazuh) com sensores de endpoint (Sysmon + Windows Firewall) e rede (Suricata), ataques simulados mapeados no MITRE ATT&CK e a **análise heurística** e investigação de cada cenário, da lacuna de visibilidade à regra customizada e ao relatório de incidente.

> Status: **Concluído (Fases 0 a 5)** — Ambiente completo de Blue Team / SOC validado de ponta a ponta: **6 cenários MITRE ATT&CK** (`T1046`, `T1110`, `T1558.003`, `T1550.002` / `T1021.002`, `T1053.005` e `T1048` / `T1048.003`) cobertos por **22 regras customizadas de análise heurística**, **tuning cirúrgico** da Fase 4 reduzindo **`-45,5%`** os alertas de nível >= 6 (`5.484 → 2.987`) sem regressão, e **Fase 5** entregando *Detection-as-Code* (`scripts/`), **Active Response (`firewall-drop`)** validado ao vivo, *smoke test* ponta a ponta e **dashboards versionados no Wazuh Dashboard + Grafana OSS** (veja o [roadmap](#roadmap)).

## Objetivos

- Construir um ambiente corporativo isolado (AD DS, DNS, DHCP, endpoint Windows 11, SIEM Linux e servidor web/sensor IDS) aplicando boas práticas de auditoria e organização (OUs e AGDLP).
- Centralizar logs de endpoints e rede no Wazuh e enriquecer a telemetria nativa com Sysmon, auditoria avançada, logs do Windows Firewall e Suricata (`eve.json`).
- Simular técnicas reais do MITRE ATT&CK em rede isolada, medir o que o ambiente enxerga **antes** e **depois** de cada melhoria de telemetria e identificar lacunas de visibilidade.
- Criar e calibrar regras customizadas no Wazuh usando **análise heurística** quando o conjunto padrão não cobre o comportamento observado.
- Documentar cada etapa e cada cenário com rigor de evidências (separando fatos observados de hipóteses), linha do tempo, IOCs e lições aprendidas.

## Arquitetura

Rede virtual isolada (`VMnet2`, `10.10.10.0/24`) no VMware Workstation, sem acesso à rede local do host. O diagrama Mermaid, plano de endereçamento, dimensionamento e decisões técnicas estão em [`docs/arquitetura.md`](docs/arquitetura.md).

| VM | Função | SO | IP | Status |
|---|---|---|---|---|
| `DC01` | Controlador de domínio (AD DS, DNS, DHCP) | Windows Server 2022 | `10.10.10.10` | Ativo |
| `WIN11-CLI01` | Estação de trabalho no domínio | Windows 11 Pro | `10.10.10.100` (DHCP `.100`–`.150`) | Ativo |
| `WEB01` | Servidor web (Nginx `1.28.3`) + sensor IDS (Suricata `8.0.3`) | Ubuntu Server `26.04.1 LTS` | `10.10.10.20` | Ativo |
| `SIEM01` | Wazuh `4.14.10` (manager, indexer, dashboard) + Grafana OSS `13.4.0` | Ubuntu Server `26.04.1 LTS` | `10.10.10.30` | Ativo |
| `KALI01` | Máquina atacante (simulação) | Kali Linux | `10.10.10.66` | Ativo |

## Stack

- **Virtualização:** VMware Workstation (rede Host-only `VMnet2`)
- **Infraestrutura Windows:** Active Directory Domain Services, DNS, DHCP e GPOs
- **SIEM / XDR / SOAR:** Wazuh `4.14.10` (all-in-one, OpenSearch `2.19.6`, Active Response `firewall-drop`)
- **Observabilidade & Dashboards:** Wazuh Dashboard (*Reporting* + NDJSON versionado) + Grafana OSS `13.4.0` (`grafana-opensearch-datasource v2.34.9`)
- **Automação (*Detection-as-Code*):** Bash (`lab-healthcheck.sh`, `deploy-rules.sh` com rollback automático, `test-rules.sh` no `wazuh-logtest` e `smoke-test-lab.sh`)
- **Telemetria de endpoint:** Sysmon (configuração SwiftOnSecurity) + Auditoria Avançada do Windows + Windows Firewall (`pfirewall.log`)
- **Telemetria de rede:** Suricata `8.0.3` (ruleset Emerging Threats Open, `53.598` regras) + Nginx `1.28.3` na `WEB01`
- **Simulação de adversário:** Kali Linux (`nmap`, `hydra`, `impacket`, `nxc`)
- **Framework de referência:** MITRE ATT&CK

## Roadmap

- [x] **Fase 0:** estrutura do repositório, documentação base e topologia
- [x] **Fase 1:** infraestrutura base — [`docs/fase-1-ad-dns-dhcp.md`](docs/fase-1-ad-dns-dhcp.md) (`DC01` com AD DS, DNS, DHCP, OUs, AGDLP, usuários, GPOs e `WIN11-CLI01` no domínio)
- [x] **Fase 2:** SIEM e telemetria — [`docs/fase-2-siem-wazuh-sysmon.md`](docs/fase-2-siem-wazuh-sysmon.md) (`SIEM01` com Wazuh `4.14.10`, agentes, Sysmon e validação da auditoria)
- [x] **Fase 3:** simulação de ataques e relatórios de incidente *(concluída: **Cenários 01 `T1046`**, **02 `T1110`**, **03 `T1558.003`**, **04 `T1550.002` / `T1021.002`**, **05 `T1053.005`** e **06 `T1048` / `T1048.003`** validados ao vivo com 22 regras customizadas de análise heurística)*
- [x] **Fase 4:** tuning de regras customizadas e redução de falsos positivos — [`docs/fase-4-tuning-fp.md`](docs/fase-4-tuning-fp.md) (`100509`/`100510` filtro `TCP` + `ignore="60"` e `100580`–`100587` cirúrgicas; redução de `-45,5%` nos alertas nível >= 6 com regressão validada ao vivo)
- [x] **Fase 5:** evolução — [`docs/fase-5-dashboards-automacao.md`](docs/fase-5-dashboards-automacao.md) (automação *Detection-as-Code* em `scripts/`, Active Response `firewall-drop` validado ao vivo na `WEB01`, *smoke test* ponta a ponta e dashboards versionados no Wazuh Dashboard + Grafana OSS)

## Cenários de ataque

| # | Cenário | Técnica (ATT&CK) | Fonte de detecção | Status | Relatório |
|---|---|---|---|---|---|
| 01 | Varredura de rede e serviços | `T1046` | Rodada 1: Sysmon (lacuna) · Rodada 2/2b: `pfirewall.log` + `100510` · Rodada 3/3b: Suricata + `100519`/`100520` | **Concluído** | [Relatório 01](scenarios/01-t1046-network-service-discovery.md) |
| 02 | Força bruta e Password Spraying (SSH/SMB/RDP) | `T1110` / `T1110.001` / `T1110.003` | `journald` (`5763`, `2502`, `100530`) · Windows `4625` (`60204`, `100531`) · Suricata (`100521`, `ET INFO RDP/NTLM`) | **Concluído** | [Relatório 02](scenarios/02-t1110-brute-force.md) |
| 03 | Kerberoasting (`svc.backup`) | `T1558.003` | Windows `4769` (`0x17` RC4) + `100540`/`100541` · Suricata `ldap`/`krb5` (`KRB_TGS_REP`) | **Concluído** | [Relatório 03](scenarios/03-t1558-003-kerberoasting.md) |
| 04 | Pass-the-Hash e movimentação lateral | `T1550.002` / `T1021.002` | Windows `4624` (tipo 3, NTLM), `5140` (`ADMIN$`/`C$`), `7045` (`LocalSystem`) + `100550`–`100553` · Sysmon `1`/`11` · Suricata `smb`/`ET INFO NTLM` | **Concluído** | [Relatório 04](scenarios/04-t1550-002-pass-the-hash.md) |
| 05 | Persistência e execução por tarefa agendada | `T1053.005` | Windows `4698`/`4699`, `TaskScheduler/Operational` XPath (`106`/`140`/`141`/`142`), Sysmon `1` (`schtasks.exe`) + `100560`–`100564` · correlação `100550`/`100551` + Suricata `ET INFO NTLM` | **Concluído** | [Relatório 05](scenarios/05-t1053-005-scheduled-task.md) |
| 06 | Exfiltração simples (HTTP `POST` / DNS) | `T1048` / `T1048.003` | Suricata `8.0.3` (`http`/`alert`/`dns` v3) + Sysmon `3`/`22` + `100570`–`100574` | **Concluído** | [Relatório 06](scenarios/06-t1048-exfiltration.md) |

Cada cenário concluído segue o [modelo de relatório de incidente](scenarios/_template-relatorio-incidente.md). O fluxo padrão de triagem de IP desconhecido, contenção e hardening transversal está consolidado em [`docs/playbook-investigacao-resposta.md`](docs/playbook-investigacao-resposta.md).

## Contexto operacional: caminho e objetivo do atacante na Kill Chain

Em incidentes corporativos reais (especialmente **ransomware de dupla extorsão** e espionagem industrial), as técnicas simuladas neste laboratório não acontecem de forma isolada — elas compõem uma cadeia contínua do acesso inicial até a exfiltração de dados sensíveis:

```mermaid
flowchart LR
  S0["Acesso Inicial<br/>(Phishing / Credencial)"]
  S1["Cenário 01 · T1046<br/>Descoberta de rede e serviços"]
  S2["Cenários 02–03 · T1110 / T1558.003<br/>Credenciais (Brute Force / Kerberoasting)"]
  S3["Cenários 04–05 · T1550.002 / T1053.005<br/>Movimentação lateral e persistência"]
  S4["Coleta e Staging · T1074 / T1560<br/>Cópia de shares/SQL/backups -> .zip em C:\\Temp"]
  S5["Cenário 06 · T1048.003<br/>Exfiltração (HTTP POST / DNS) -> Servidor externo"]

  S0 --> S1 --> S2 --> S3 --> S4 --> S5
```

- **O que o adversário busca no dia a dia:** bases de ERP/CRM e dados de clientes/RH (LGPD/PII), propriedade intelectual (código-fonte, projetos técnicos/CAD, contratos) e ativos críticos de infraestrutura (backups do AD `ntds.dit`, cofres de senhas `.kdbx`, chaves de nuvem/API e caixas `.pst`).
- **Onde esses arquivos estão e como ele chega lá:** raramente ficam na primeira estação invadida. Após o acesso inicial (`WIN11-CLI01`), o atacante descobre a rede interna (`T1046`), obtém credenciais privilegiadas ou de serviço (`T1110`, `T1558.003`), movimenta-se lateralmente e estabelece persistência (`T1550.002`, `T1053.005`) para alcançar **servidores de arquivos SMB**, **bancos SQL**, **backups** ou **SharePoint/OneDrive**, compacta os dados em staging (`C:\Temp\*.zip`) e os envia para infraestrutura externa (`T1048` / `T1567`) via HTTP/HTTPS `POST` ou DNS codificado.

## Dashboards de SOC & Observabilidade (*Dashboard-as-Code*)

Os painéis consolidados da Fase 5 cobrem todo o histórico operacional do laboratório (`39.417+` alertas, `22` regras de análise heurística `100510`–`100574`, cobertura MITRE ATT&CK e ações de Active Response `651`/`652`) e estão versionados para importação em [`configs/dashboards/`](configs/dashboards/README.md):

| Wazuh Dashboard (OpenSearch Dashboards `2.19.6`) | Grafana OSS `13.4.0` (`grafana-opensearch-datasource`) |
|---|---|
| ![Wazuh Dashboard SOC](evidence/fase5/fase5-wazuh-dashboard-soc-topo.png) | ![Grafana SOC Dashboard](evidence/fase5/fase5-grafana-soc-topo.jpg) |

---

## Documentação e artefatos

```text
.
├── README.md
├── docs/
│   ├── arquitetura.md                 # Topologia, plano de IPs, dimensionamento e decisões
│   ├── estado-do-lab.md               # Registro consolidado do estado final do projeto
│   ├── fase-1-ad-dns-dhcp.md          # Montagem do DC01 (AD DS, DNS, DHCP, GPOs) e WIN11-CLI01
│   ├── fase-2-siem-wazuh-sysmon.md    # Wazuh 4.14.10, agentes, Sysmon e casos iniciais de FP
│   ├── fase-4-tuning-fp.md            # Baseline, 9 regras cirúrgicas de tuning (-45,5% lvl>=6) e regressão
│   ├── fase-5-dashboards-automacao.md # Automação, Active Response, smoke test, Wazuh Dashboard e Grafana
│   ├── playbook-investigacao-resposta.md # Investigação de IP desconhecido, contenção e hardening
│   └── troubleshooting.md             # Problemas reais enfrentados e resolvidos nas Fases 1–5
├── scripts/
│   ├── README.md                      # Guia dos scripts de Detection-as-Code e smoke test
│   ├── lab-healthcheck.sh             # Health-check do SIEM01, serviços, regras e agentes
│   ├── deploy-rules.sh                # Deploy seguro com backup, wazuh-analysisd -t e rollback
│   ├── test-rules.sh                  # Suíte de regressão no wazuh-logtest (11 PASS / 0 FAIL)
│   └── smoke-test-lab.sh              # Smoke test ponta a ponta no KALI01 com dupla trava
├── configs/
│   ├── dashboards/
│   │   ├── README.md                  # Instruções de importação dos dashboards
│   │   ├── wazuh-soc-dashboard.ndjson # Pacote NDJSON (12 objetos) para OpenSearch Dashboards 2.19.6
│   │   └── grafana-soc-dashboard.json # Dashboard JSON (11 painéis dark) para Grafana OSS 13.4.0
│   └── wazuh/
│       ├── agent-localfile-pfirewall.xml
│       ├── agent-localfile-suricata.xml
│       ├── agent-localfile-taskscheduler.xml
│       └── manager-active-response.xml # Bloco Active Response (5763 -> firewall-drop 60s) + whitelist
├── detections/
│   └── wazuh/
│       ├── README.md                  # Instalação, validação no wazuh-logtest e notas de tuning
│       ├── windows-firewall_rules.xml # Regras 100509 (TCP) e 100510 (T1046, ignore="60") sobre pfirewall.log
│       ├── tuning_fp_rules.xml        # Regras cirúrgicas 100580-100587 (supressão de FPs da Fase 4)
│       ├── suricata_custom_rules.xml  # Regras customizadas 100519/100520 (T1046) e 100521 (T1110)
│       ├── t1110_brute_force_rules.xml # Regras 100530 (OpenSSH 9.8+) e 100531 (Password Spraying)
│       ├── t1558_kerberoasting_rules.xml # Regras 100540 e 100541 (Kerberoasting T1558.003)
│       ├── t1550_pth_lateral_rules.xml   # Regras 100550-100553 (Pass-the-Hash e lateral SMB)
│       ├── t1053_scheduled_task_rules.xml # Regras 100560-100564 (Tarefas agendadas T1053.005)
│       ├── t1048_exfiltration_rules.xml   # Regras 100570-100574 (Exfiltração HTTP/DNS T1048.003)
│       ├── amostra-pfirewall.log      # Linhas de amostra para teste no wazuh-logtest
│       ├── amostra-suricata-eve.json  # Eventos JSON de amostra para teste (T1046)
│       ├── amostra-suricata-t1110.json # Evento JSON real sid:2006546 para teste (100521)
│       └── amostra-openssh-penalty.log # Linhas reais do OpenSSH 9.8+ para teste (100530)
├── scenarios/
│   ├── _template-relatorio-incidente.md
│   ├── 01-t1046-network-service-discovery.md
│   ├── 02-t1110-brute-force.md
│   ├── 03-t1558-003-kerberoasting.md
│   ├── 04-t1550-002-pass-the-hash.md
│   ├── 05-t1053-005-scheduled-task.md
│   └── 06-t1048-exfiltration.md
└── evidence/                          # Prints sanitizados (fase1/..fase5/, t1558/, t1550/, t1053/, t1048/) e saídas (t1046/, t1110/)
```

## Principais aprendizados até aqui

- **Visibilidade comparativa em 3 camadas (`T1046`):** o mesmo `nmap -sS -p-` gerou **0 eventos** no Sysmon (Rodada 1), amostra parcial de **8 `DROP`** no `pfirewall.log` do `DC01` com ~16 s de latência (Rodada 2b, regra `100510`), e visibilidade total de **66.323 fluxos** no Suricata da `WEB01` com alerta heurístico nível 10 (`100520`) em apenas **465 ms** de latência (Rodada 3b).
- **Força bruta vertical vs. *Password Spraying* (`T1110`):** a regra nativa `60204` (`8` falhas em `240 s`) pegou força bruta vertical em SMB (~108 ms) e RDP (~42 s), mas não alertou na 1ª onda de *Password Spraying* (4 contas). A regra de **análise heurística** `100531` (`same_field` IP + `different_field` usuário, `3+` contas em `5 min`) fechou a lacuna e disparou ao vivo nível `10` (`T1110.003`) em **30 ms**.
- **Comportamento de sistemas modernos exige atualização de regras:** o `PerSourcePenalties` do OpenSSH `9.8+` (Ubuntu `26.04`) caía silenciosamente na regra `1002` (nível `2`) no Wazuh até a criação da `100530`; e no Windows 11 com NLA ativo, falhas RDP chegam como `4625` `LogonType 3` (idêntico a SMB), sendo diferenciadas pela correlação (~450 ms) com o Suricata (`ET INFO RDP`).
- **Ponto cego real no Wazuh `4.14.10` para Kerberoasting (`T1558.003`):** o Event ID `4769` cai na regra nativa `60106`, mas requisições remotas com padrão IPv4 (`::ffff:10.10.10.66`) são sequestradas pela regra `92651` (`level="0"`, que não filtra `eventID=4624`) e silenciadas no SIEM; além disso, o Suricata registrou `ldap` + `krb5` (`KRB_TGS_REP`) sem gerar `event_type: "alert"`. Herdando de `<if_sid>60106, 92651</if_sid>`, as regras heurísticas **`100540`** (nível `10`, RC4 `0x17` contra conta de serviço) e **`100541`** (nível `12`, `3+` em `120 s`) foram validadas ao vivo com **860 ms** de latência e **0 falsos positivos**.
- **Pass-the-Hash e movimentação lateral SMB (`T1550.002` / `T1021.002`):** no baseline, mesmo a execução remota completa como `NT AUTHORITY\SYSTEM` via serviço (`7045` + Sysmon `1`/`11`) não passou de nível `6` no Wazuh, enquanto o acesso a `ADMIN$`/`C$` gerou `0` eventos `5140` (`Audit File Share` desligado). Ativar `Audit File Share` na GPO revelou ainda a sobrescrita clássica *Legacy* vs. *Advanced Audit Policy* (que zerou `Audit Logon` até ser configurado na seção avançada) e um falso positivo de regex em `IPC$`. Após os ajustes, as regras heurísticas **`100550`–`100553`** (níveis `8` a `12`) foram validadas ao vivo com `0` falsos positivos e latência de **`922–1.044 ms`**.
- **Persistência e execução via tarefa agendada (`T1053.005`):** no baseline, tanto `schtasks.exe` quanto PowerShell `Register-ScheduledTask` geraram **`0` alertas** no SIEM (`Other Object Access Events` desligado, `TaskScheduler/Operational` fora do `ossec.conf` e zero regras nativas para `schtasks.exe` ou `4699`), enquanto o `impacket-atexec` remoto não disparou nenhum alerta `T1053.005`. Habilitar a auditoria na GPO, coletar `TaskScheduler/Operational` com filtro XPath (`106`/`140`/`141`/`142`) e criar as regras heurísticas **`100560`–`100564`** (níveis `8` a `12`) fechou as 3 superfícies com `0` falsos positivos e latência **`1.002–1.206 ms`** — incluindo correlação de tarefa efêmera (`100564`, `28,7 ms` no Windows) após comprovar empiricamente que `rpcCallClientLocality` retorna `"0"` mesmo via `\pipe\atsvc` remoto.
- **Exfiltração por protocolo alternativo em 2 camadas (`T1048` / `T1048.003`):** no baseline do Wazuh `4.14.10` (`0` regras nativas `T1048` fora de Amazon Security Lake), o upload HTTP `POST` de `35.098` bytes (`.zip` fictício na porta `8080`) gerou apenas `86601` nível `3` sem MITRE e `0` alertas Sysmon ID `3` (`92101` em `level="0"`), enquanto a exfiltração DNS codificada completou a reconstrução da string no `KALI01` com **`0` alertas**. As regras heurísticas **`100570`–`100574`** (níveis `8`, `10` e `12`, herdando de `86602`, `86601`, `61605/92101` e `61650`) geraram **`22` alertas** e **`0` falsos positivos** na Rodada 2 (latência **`592–599 ms`** na rede e **`1.963–1.986 ms`** no endpoint), provando na prática a complementaridade Sysmon + Suricata quando `curl.exe` encerrou rápido (`<unknown process>` no Sysmon ID `3`) e foi capturado pela rede.
- **Engenharia de ingestão no SIEM importa tanto quanto a regra:** na Rodada 3 (`T1046`), despejar `event_type: "flow"` no `eve.json` lotou o buffer do agente Wazuh (`Agent event queue is full`, regras `202`/`203`); desabilitar `flow` e `stats` no `eve-log` do Suricata resolveu o problema na raiz (`0` alertas `202`/`203`).
- **Triagem baseada em evidência e tuning cirúrgico (Fase 4):** a auditoria completa de `33.565` alertas históricos no `SIEM01` revelou não apenas os 6 FPs catalogados (`SilentCleanup`, `__PSScriptPolicyTest_*.ps1`, `MpCmdRun.exe`, `Spotify P2P`, SSH admin `10.10.10.1` e duplicidade da `100510`), mas também **`1.140` alertas `510`** causados pelos binários Rust `uutils-coreutils` do Ubuntu `26.04`, **`528` alertas `92066`** do módulo SCA (`SecEdit.exe`), **`45` alertas `61640`** (`svchost → explorer` COM) e **`29` FPs `UDP`** do `DC01` na própria `100510`. Com `9` intervenções cirúrgicas (`100509`/`100510` + `100580`–`100587`), os alertas de nível >= 6 caíram **`-45,5%`** (`5.484 → 2.987`) com `0` regressões ao vivo.
- **Operacionalização, SOAR e Observabilidade (Fase 5):** scripts de *Detection-as-Code* (`lab-healthcheck.sh`, `deploy-rules.sh` com rollback automático e `test-rules.sh` fechando `11 PASS / 0 FAIL` no `wazuh-logtest` sem poluir o SIEM), Active Response (`firewall-drop`, `timeout=60`, `rules_id=5763`) com `<white_list>` administrativa validado ao vivo (`100% packet loss` em ~1 s e desbloqueio automático `652` em `60,014 s`), *smoke test* ponta a ponta validando `4` regras heurísticas (`100519`/`100520`/`100570`/`100571`) em `4 s`, e dashboards versionados em [`configs/dashboards/`](configs/dashboards/README.md) no Wazuh Dashboard (`OpenSearch 2.19.6`, com *Reporting*) + Grafana OSS `13.4.0`.

## Escopo e uso responsável

Todos os testes e ataques descritos neste repositório são executados exclusivamente contra as máquinas virtuais deste laboratório, em rede virtual isolada (`10.10.10.0/24`), para fins educacionais e de estudo em Blue Team / SOC. Não utilize essas técnicas contra sistemas sem autorização explícita.

## Autor

**Murilo Eidy Menin Asano** — [LinkedIn](https://www.linkedin.com/in/murilo-eidy) · [GitHub (@Eidyyy)](https://github.com/Eidyyy)
