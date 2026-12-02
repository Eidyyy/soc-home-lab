# SOC Home Lab: detecção de ataques em Active Directory com Wazuh, Sysmon e Suricata

Laboratório de Blue Team / SOC montado do zero em VMware Workstation: uma rede corporativa fictícia com Active Directory (`soclab.local`), telemetria centralizada em um SIEM (Wazuh) com sensores de endpoint (Sysmon + Windows Firewall) e rede (Suricata), ataques simulados mapeados no MITRE ATT&CK e a **análise heurística** e investigação de cada cenário, da lacuna de visibilidade à regra customizada e ao relatório de incidente.

> Status: **em andamento** — Fases 0, 1 e 2 concluídas; Fase 3 em andamento com o **Cenário 01 (`T1046`) concluído** nas três camadas (Sysmon, Windows Firewall e Suricata na `WEB01`). Os demais cenários e ajustes serão adicionados de forma incremental conforme concluídos (veja o [roadmap](#roadmap)).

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
- **Simulação de adversário:** Kali Linux (`nmap`, `hydra`, `impacket`)
- **Framework de referência:** MITRE ATT&CK

## Roadmap

- [x] **Fase 0:** estrutura do repositório, documentação base e topologia
- [x] **Fase 1:** infraestrutura base — [`docs/fase-1-ad-dns-dhcp.md`](docs/fase-1-ad-dns-dhcp.md) (`DC01` com AD DS, DNS, DHCP, OUs, AGDLP, usuários, GPOs e `WIN11-CLI01` no domínio)
- [x] **Fase 2:** SIEM e telemetria — [`docs/fase-2-siem-wazuh-sysmon.md`](docs/fase-2-siem-wazuh-sysmon.md) (`SIEM01` com Wazuh `4.14.10`, agentes, Sysmon e validação da auditoria)
- [ ] **Fase 3:** simulação de ataques e relatórios de incidente *(em andamento: `KALI01` e `WEB01` + Suricata prontos; **Cenário 01 `T1046` concluído** nas Rodadas 1, 2/2b e 3/3b; próximos: `T1110`, `T1558.003` Kerberoasting, etc.)*
- [ ] **Fase 4:** tuning de regras customizadas e redução de falsos positivos (`SilentCleanup`, duplicidade da `100510`, `ET INFO Spotify P2P Client`, SSH administrativo do host `10.10.10.1`)
- [ ] **Fase 5:** evolução (dashboards/relatórios e automação do lab)

## Cenários de ataque

| # | Cenário | Técnica (ATT&CK) | Fonte de detecção | Status | Relatório |
|---|---|---|---|---|---|
| 01 | Varredura de rede e serviços | `T1046` | Rodada 1: Sysmon (lacuna) · Rodada 2/2b: `pfirewall.log` + `100510` · Rodada 3/3b: Suricata + `100519`/`100520` | **Concluído** | [Relatório 01](scenarios/01-t1046-network-service-discovery.md) |
| 02 | Força bruta (RDP/SMB/SSH) | `T1110` | Windows `4625` / `journald` / Suricata | Planejado | — |
| 03 | Kerberoasting (`svc.backup`) | `T1558.003` | Windows `4769` (RC4) | Planejado | — |
| 04 | Pass-the-Hash e movimentação lateral | `T1550.002` / `T1021.002` | Windows `4624` (tipo 3, NTLM) | Planejado | — |
| 05 | Persistência por tarefa agendada | `T1053.005` | Windows `4698`, Sysmon `1` | Planejado | — |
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
│       └── agent-localfile-suricata.xml
├── detections/
│   └── wazuh/
│       ├── README.md                  # Instalação, validação no wazuh-logtest e notas de tuning
│       ├── windows-firewall_rules.xml # Regra customizada 100510 (T1046 — Windows Firewall)
│       ├── suricata_custom_rules.xml  # Regras customizadas 100519/100520 (T1046 — Suricata IDS)
│       ├── amostra-pfirewall.log      # Linhas de amostra para teste no wazuh-logtest
│       └── amostra-suricata-eve.json  # Eventos JSON de amostra para teste no wazuh-logtest
├── scenarios/
│   ├── _template-relatorio-incidente.md
│   └── 01-t1046-network-service-discovery.md
└── evidence/                          # Prints sanitizados e saídas do nmap
```

## Principais aprendizados até aqui

- **Visibilidade comparativa em 3 camadas (`T1046`):** o mesmo `nmap -sS -p-` gerou **0 eventos** no Sysmon (Rodada 1), amostra parcial de **8 `DROP`** no `pfirewall.log` do `DC01` com ~16 s de latência (Rodada 2b, regra `100510`), e visibilidade total de **66.323 fluxos** no Suricata da `WEB01` com alerta heurístico nível 10 (`100520`) em apenas **465 ms** de latência (Rodada 3b).
- **Engenharia de ingestão no SIEM importa tanto quanto a regra:** na Rodada 3, despejar `event_type: "flow"` no `eve.json` lotou o buffer do agente Wazuh (`Agent event queue is full`, regras `202`/`203`) ~60 s após o scan; desabilitar `flow` e `stats` no `eve-log` do Suricata resolveu o problema na raiz (`0` alertas `202`/`203` na Rodada 3b).
- **Configurar `EXTERNAL_NET` de acordo com o cenário:** em simulações de ameaça interna (*assumed breach*) na mesma sub-rede (`10.10.10.0/24`), alterar `EXTERNAL_NET` para `"any"` no Suricata foi essencial para disparar assinaturas `ET SCAN`.
- **Testar sempre no `wazuh-logtest`:** evitou decoders redundantes no `pfirewall.log`, revelou `<options>no_log</options>` na `4101` e validou a correlação de campos JSON dinâmicos (`<same_field>src_ip</same_field>`, `<different_field>dest_port</different_field>`) na `100520` antes do deploy.
- **Sincronização de relógio e gestão de falsos positivos:** corrigir o relógio do `DC01` (~5 h adiantado) garantiu correlação precisa, e casos reais de ruído (`SilentCleanup`, `ET INFO Spotify P2P Client`, SSH administrativo do host `10.10.10.1`) foram documentados para a Fase 4 de tuning.

## Escopo e uso responsável

Todos os testes e ataques descritos neste repositório são executados exclusivamente contra as máquinas virtuais deste laboratório, em rede virtual isolada (`10.10.10.0/24`), para fins educacionais e de estudo em Blue Team / SOC. Não utilize essas técnicas contra sistemas sem autorização explícita.

## Autor

**Murilo Eidy Menin Asano** — [LinkedIn](https://www.linkedin.com/in/murilo-eidy) · [GitHub (@Eidyyy)](https://github.com/Eidyyy)
