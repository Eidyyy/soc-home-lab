# SOC Home Lab: detecção de ataques em Active Directory com Wazuh, Sysmon e Suricata

Laboratório de Blue Team / SOC montado do zero em VMware Workstation: uma rede corporativa fictícia com Active Directory (`soclab.local`), telemetria centralizada em um SIEM (Wazuh) com sensores de endpoint (Sysmon + Windows Firewall) e rede (Suricata), ataques simulados mapeados no MITRE ATT&CK e a **análise heurística** e investigação de cada cenário, da lacuna de visibilidade à regra customizada e ao relatório de incidente.

> Status: **em andamento** — Fases 0, 1 e 2 concluídas; Fase 3 em andamento com os **Cenários 01 (`T1046`), 02 (`T1110`), 03 (`T1558.003` — Kerberoasting), 04 (`T1550.002` / `T1021.002` — Pass-the-Hash e movimentação lateral) e 05 (`T1053.005` — Persistência e execução via tarefa agendada) concluídos**, com regras customizadas de análise heurística `100510`, `100519`–`100521`, `100530`–`100531`, `100540`–`100541`, `100550`–`100553` e `100560`–`100564`. Os demais cenários e ajustes serão adicionados de forma incremental conforme concluídos (veja o [roadmap](#roadmap)).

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
| `SIEM01` | Wazuh `4.14.10` (manager, indexer, dashboard) | Ubuntu Server `26.04.1 LTS` | `10.10.10.30` | Ativo |
| `KALI01` | Máquina atacante (simulação) | Kali Linux | `10.10.10.66` | Ativo |

## Stack

- **Virtualização:** VMware Workstation (rede Host-only `VMnet2`)
- **Infraestrutura Windows:** Active Directory Domain Services, DNS, DHCP e GPOs
- **SIEM / XDR:** Wazuh `4.14.10` (all-in-one)
- **Telemetria de endpoint:** Sysmon (configuração SwiftOnSecurity) + Auditoria Avançada do Windows + Windows Firewall (`pfirewall.log`)
- **Telemetria de rede:** Suricata `8.0.3` (ruleset Emerging Threats Open, `53.598` regras) + Nginx `1.28.3` na `WEB01`
- **Simulação de adversário:** Kali Linux (`nmap`, `hydra`, `impacket`, `nxc`)
- **Framework de referência:** MITRE ATT&CK

## Roadmap

- [x] **Fase 0:** estrutura do repositório, documentação base e topologia
- [x] **Fase 1:** infraestrutura base — [`docs/fase-1-ad-dns-dhcp.md`](docs/fase-1-ad-dns-dhcp.md) (`DC01` com AD DS, DNS, DHCP, OUs, AGDLP, usuários, GPOs e `WIN11-CLI01` no domínio)
- [x] **Fase 2:** SIEM e telemetria — [`docs/fase-2-siem-wazuh-sysmon.md`](docs/fase-2-siem-wazuh-sysmon.md) (`SIEM01` com Wazuh `4.14.10`, agentes, Sysmon e validação da auditoria)
- [ ] **Fase 3:** simulação de ataques e relatórios de incidente *(em andamento: **Cenário 01 `T1046`**, **Cenário 02 `T1110`**, **Cenário 03 `T1558.003`**, **Cenário 04 `T1550.002` / `T1021.002`** e **Cenário 05 `T1053.005`** concluídos; próximos: `T1547.001` persistência por chave Run, `T1003.001`, `T1048`)*
- [ ] **Fase 4:** tuning de regras customizadas e redução de falsos positivos (`SilentCleanup`, `powershell.exe` `__PSScriptPolicyTest_*.ps1` `92213`, `MpCmdRun.exe` `92217`, duplicidade da `100510`, `ET INFO Spotify P2P Client`, SSH administrativo do host `10.10.10.1`)
- [ ] **Fase 5:** evolução (dashboards/relatórios e automação do lab)

## Cenários de ataque

| # | Cenário | Técnica (ATT&CK) | Fonte de detecção | Status | Relatório |
|---|---|---|---|---|---|
| 01 | Varredura de rede e serviços | `T1046` | Rodada 1: Sysmon (lacuna) · Rodada 2/2b: `pfirewall.log` + `100510` · Rodada 3/3b: Suricata + `100519`/`100520` | **Concluído** | [Relatório 01](scenarios/01-t1046-network-service-discovery.md) |
| 02 | Força bruta e Password Spraying (SSH/SMB/RDP) | `T1110` / `T1110.001` / `T1110.003` | `journald` (`5763`, `2502`, `100530`) · Windows `4625` (`60204`, `100531`) · Suricata (`100521`, `ET INFO RDP/NTLM`) | **Concluído** | [Relatório 02](scenarios/02-t1110-brute-force.md) |
| 03 | Kerberoasting (`svc.backup`) | `T1558.003` | Windows `4769` (`0x17` RC4) + `100540`/`100541` · Suricata `ldap`/`krb5` (`KRB_TGS_REP`) | **Concluído** | [Relatório 03](scenarios/03-t1558-003-kerberoasting.md) |
| 04 | Pass-the-Hash e movimentação lateral | `T1550.002` / `T1021.002` | Windows `4624` (tipo 3, NTLM), `5140` (`ADMIN$`/`C$`), `7045` (`LocalSystem`) + `100550`–`100553` · Sysmon `1`/`11` · Suricata `smb`/`ET INFO NTLM` | **Concluído** | [Relatório 04](scenarios/04-t1550-002-pass-the-hash.md) |
| 05 | Persistência e execução por tarefa agendada | `T1053.005` | Windows `4698`/`4699`, `TaskScheduler/Operational` XPath (`106`/`140`/`141`/`142`), Sysmon `1` (`schtasks.exe`) + `100560`–`100564` · correlação `100550`/`100551` + Suricata `ET INFO NTLM` | **Concluído** | [Relatório 05](scenarios/05-t1053-005-scheduled-task.md) |
| 06 | Persistência por chave Run | `T1547.001` | Sysmon `13` | Planejado | — |
| 07 | Dump de credenciais (LSASS) | `T1003.001` | Sysmon `10` | Planejado | — |
| 08 | Exfiltração simples | `T1048` | Suricata / Sysmon `3` | Planejado | — |

Cada cenário concluído segue o [modelo de relatório de incidente](scenarios/_template-relatorio-incidente.md).

## Documentação e artefatos

```text
.
├── README.md
├── docs/
│   ├── arquitetura.md                 # Topologia, plano de IPs, dimensionamento e decisões
│   ├── fase-1-ad-dns-dhcp.md          # Montagem do DC01 (AD DS, DNS, DHCP, GPOs) e WIN11-CLI01
│   ├── fase-2-siem-wazuh-sysmon.md    # Wazuh 4.14.10, agentes, Sysmon e casos iniciais de FP
│   └── troubleshooting.md             # Problemas reais enfrentados e resolvidos no lab
├── configs/
│   └── wazuh/
│       ├── agent-localfile-pfirewall.xml
│       ├── agent-localfile-suricata.xml
│       └── agent-localfile-taskscheduler.xml
├── detections/
│   └── wazuh/
│       ├── README.md                  # Instalação, validação no wazuh-logtest e notas de tuning
│       ├── windows-firewall_rules.xml # Regra customizada 100510 (T1046 — Windows Firewall)
│       ├── suricata_custom_rules.xml  # Regras customizadas 100519/100520 (T1046) e 100521 (T1110)
│       ├── t1110_brute_force_rules.xml # Regras 100530 (OpenSSH 9.8+) e 100531 (Password Spraying)
│       ├── t1558_kerberoasting_rules.xml # Regras 100540 e 100541 (Kerberoasting T1558.003)
│       ├── t1550_pth_lateral_rules.xml   # Regras 100550-100553 (Pass-the-Hash e lateral SMB)
│       ├── t1053_scheduled_task_rules.xml # Regras 100560-100564 (Tarefas agendadas T1053.005)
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
│   └── 05-t1053-005-scheduled-task.md
└── evidence/                          # Prints sanitizados (fase1/, fase2/, fase3/, t1558/, t1550/, t1053/) e saídas (t1046/, t1110/)
```

## Principais aprendizados até aqui

- **Visibilidade comparativa em 3 camadas (`T1046`):** o mesmo `nmap -sS -p-` gerou **0 eventos** no Sysmon (Rodada 1), amostra parcial de **8 `DROP`** no `pfirewall.log` do `DC01` com ~16 s de latência (Rodada 2b, regra `100510`), e visibilidade total de **66.323 fluxos** no Suricata da `WEB01` com alerta heurístico nível 10 (`100520`) em apenas **465 ms** de latência (Rodada 3b).
- **Força bruta vertical vs. *Password Spraying* (`T1110`):** a regra nativa `60204` (`8` falhas em `240 s`) pegou força bruta vertical em SMB (~108 ms) e RDP (~42 s), mas não alertou na 1ª onda de *Password Spraying* (4 contas). A regra de **análise heurística** `100531` (`same_field` IP + `different_field` usuário, `3+` contas em `5 min`) fechou a lacuna e disparou ao vivo nível `10` (`T1110.003`) em **30 ms**.
- **Comportamento de sistemas modernos exige atualização de regras:** o `PerSourcePenalties` do OpenSSH `9.8+` (Ubuntu `26.04`) caía silenciosamente na regra `1002` (nível `2`) no Wazuh até a criação da `100530`; e no Windows 11 com NLA ativo, falhas RDP chegam como `4625` `LogonType 3` (idêntico a SMB), sendo diferenciadas pela correlação (~450 ms) com o Suricata (`ET INFO RDP`).
- **Ponto cego real no Wazuh `4.14.10` para Kerberoasting (`T1558.003`):** o Event ID `4769` cai na regra nativa `60106`, mas requisições remotas com padrão IPv4 (`::ffff:10.10.10.66`) são sequestradas pela regra `92651` (`level="0"`, que não filtra `eventID=4624`) e silenciadas no SIEM; além disso, o Suricata registrou `ldap` + `krb5` (`KRB_TGS_REP`) sem gerar `event_type: "alert"`. Herdando de `<if_sid>60106, 92651</if_sid>`, as regras heurísticas **`100540`** (nível `10`, RC4 `0x17` contra conta de serviço) e **`100541`** (nível `12`, `3+` em `120 s`) foram validadas ao vivo com **860 ms** de latência e **0 falsos positivos**.
- **Pass-the-Hash e movimentação lateral SMB (`T1550.002` / `T1021.002`):** no baseline, mesmo a execução remota completa como `NT AUTHORITY\SYSTEM` via serviço (`7045` + Sysmon `1`/`11`) não passou de nível `6` no Wazuh, enquanto o acesso a `ADMIN$`/`C$` gerou `0` eventos `5140` (`Audit File Share` desligado). Ativar `Audit File Share` na GPO revelou ainda a sobrescrita clássica *Legacy* vs. *Advanced Audit Policy* (que zerou `Audit Logon` até ser configurado na seção avançada) e um falso positivo de regex em `IPC$`. Após os ajustes, as regras heurísticas **`100550`–`100553`** (níveis `8` a `12`) foram validadas ao vivo com `0` falsos positivos e latência de **`922–1.044 ms`**.
- **Persistência e execução via tarefa agendada (`T1053.005`):** no baseline, tanto `schtasks.exe` quanto PowerShell `Register-ScheduledTask` geraram **`0` alertas** no SIEM (`Other Object Access Events` desligado, `TaskScheduler/Operational` fora do `ossec.conf` e zero regras nativas para `schtasks.exe` ou `4699`), enquanto o `impacket-atexec` remoto não disparou nenhum alerta `T1053.005`. Habilitar a auditoria na GPO, coletar `TaskScheduler/Operational` com filtro XPath (`106`/`140`/`141`/`142`) e criar as regras heurísticas **`100560`–`100564`** (níveis `8` a `12`) fechou as 3 superfícies com `0` falsos positivos e latência **`1.002–1.206 ms`** — incluindo correlação de tarefa efêmera (`100564`, `28,7 ms` no Windows) após comprovar empiricamente que `rpcCallClientLocality` retorna `"0"` mesmo via `\pipe\atsvc` remoto.
- **Engenharia de ingestão no SIEM importa tanto quanto a regra:** na Rodada 3 (`T1046`), despejar `event_type: "flow"` no `eve.json` lotou o buffer do agente Wazuh (`Agent event queue is full`, regras `202`/`203`); desabilitar `flow` e `stats` no `eve-log` do Suricata resolveu o problema na raiz (`0` alertas `202`/`203`).
- **Triagem baseada em evidência separa ataques reais de falsos positivos:** alertas críticos como `92213` (nível `15`) no `DC01` foram investigados pelos campos `image`/`targetFilename` do Sysmon ID `11` e comprovados como comportamentos nativos do Windows (`powershell.exe` `__PSScriptPolicyTest_*.ps1`, `cleanmgr.exe` `SilentCleanup` e `MpCmdRun.exe`), catalogados para tuning na Fase 4.

## Escopo e uso responsável

Todos os testes e ataques descritos neste repositório são executados exclusivamente contra as máquinas virtuais deste laboratório, em rede virtual isolada (`10.10.10.0/24`), para fins educacionais e de estudo em Blue Team / SOC. Não utilize essas técnicas contra sistemas sem autorização explícita.

## Autor

**Murilo Eidy Menin Asano** — [LinkedIn](https://www.linkedin.com/in/murilo-eidy) · [GitHub (@Eidyyy)](https://github.com/Eidyyy)
