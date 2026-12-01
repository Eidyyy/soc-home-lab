# SOC Home Lab: detecção de ataques em Active Directory com Wazuh e Sysmon

Laboratório de Blue Team / SOC montado do zero em VMware Workstation: uma rede corporativa fictícia com Active Directory (`soclab.local`), telemetria centralizada em um SIEM (Wazuh), ataques simulados mapeados no MITRE ATT&CK e a **análise heurística** e investigação de cada cenário, da lacuna de visibilidade à regra customizada e ao relatório de incidente.

> Status: **em andamento** — Fases 0, 1 e 2 concluídas; Fase 3 iniciada com o **Cenário 01 (`T1046`)** documentado nas Rodadas 1 e 2. Os demais cenários e ajustes serão adicionados de forma incremental conforme concluídos (veja o [roadmap](#roadmap)).

## Objetivos

- Construir um ambiente corporativo isolado (AD DS, DNS, DHCP, endpoint Windows 11, SIEM Linux e futura VM web/sensor) aplicando boas práticas de auditoria e organização (OUs e AGDLP).
- Centralizar logs de endpoints e rede no Wazuh e enriquecer a telemetria nativa do Windows com Sysmon, auditoria avançada e logs do Windows Firewall.
- Simular técnicas reais do MITRE ATT&CK em rede isolada, medir o que o ambiente enxerga **antes** e **depois** de cada melhoria de telemetria e identificar lacunas de visibilidade.
- Criar e calibrar regras customizadas no Wazuh usando **análise heurística** quando o conjunto padrão não cobre o comportamento observado.
- Documentar cada etapa e cada cenário com rigor de evidências (separando fatos observados de hipóteses), linha do tempo, IOCs e lições aprendidas.

## Arquitetura

Rede virtual isolada (`VMnet2`, `10.10.10.0/24`) no VMware Workstation, sem acesso à rede local do host. O diagrama Mermaid, plano de endereçamento, dimensionamento e decisões técnicas estão em [`docs/arquitetura.md`](docs/arquitetura.md).

| VM | Função | SO | IP | Status |
|---|---|---|---|---|
| `DC01` | Controlador de domínio (AD DS, DNS, DHCP) | Windows Server 2022 | `10.10.10.10` | Ativo |
| `WIN11-CLI01` | Estação de trabalho no domínio | Windows 11 Pro | `10.10.10.100` (DHCP `.100`–`.150`) | Ativo |
| `SIEM01` | Wazuh 4.14.10 (manager, indexer, dashboard) | Ubuntu Server 24.04 | `10.10.10.30` | Ativo |
| `KALI01` | Máquina atacante (simulação) | Kali Linux | `10.10.10.66` | Ativo |
| `WEB01` | Servidor web Linux + sensor de rede (Suricata) | Ubuntu Server | `10.10.10.20` | Planejado |

## Stack

- **Virtualização:** VMware Workstation (rede Host-only `VMnet2`)
- **Infraestrutura Windows:** Active Directory Domain Services, DNS, DHCP e GPOs
- **SIEM / XDR:** Wazuh `4.14.10` (all-in-one)
- **Telemetria de endpoint:** Sysmon (configuração SwiftOnSecurity) + Auditoria Avançada do Windows + Windows Firewall (`pfirewall.log`)
- **Telemetria de rede (próxima etapa):** Suricata no `WEB01`
- **Simulação de adversário:** Kali Linux (`nmap`, `hydra`, `impacket`)
- **Framework de referência:** MITRE ATT&CK

## Roadmap

- [x] **Fase 0:** estrutura do repositório, documentação base e topologia
- [x] **Fase 1:** infraestrutura base — [`docs/fase-1-ad-dns-dhcp.md`](docs/fase-1-ad-dns-dhcp.md) (`DC01` com AD DS, DNS, DHCP, OUs, AGDLP, usuários, GPOs e `WIN11-CLI01` no domínio)
- [x] **Fase 2:** SIEM e telemetria — [`docs/fase-2-siem-wazuh-sysmon.md`](docs/fase-2-siem-wazuh-sysmon.md) (`SIEM01` com Wazuh 4.14.10, agentes, Sysmon e validação da auditoria)
- [ ] **Fase 3:** simulação de ataques e relatórios de incidente *(em andamento: `KALI01` pronto; `T1046` Rodadas 1 e 2 concluídas; próximo: `WEB01` + Suricata para Rodada 3)*
- [ ] **Fase 4:** tuning de regras customizadas e redução de falsos positivos (SilentCleanup, duplicidade da `100510`, instalação administrativa)
- [ ] **Fase 5:** evolução (dashboards/relatórios e automação do lab)

## Cenários de ataque

| # | Cenário | Técnica (ATT&CK) | Fonte de detecção | Status | Relatório |
|---|---|---|---|---|---|
| 01 | Varredura de rede e serviços | `T1046` | Rodada 1: Sysmon (lacuna) · Rodada 2: `pfirewall.log` + regra `100510` · Rodada 3: Suricata | Rodadas 1 e 2 concluídas | [Relatório 01](scenarios/01-t1046-network-service-discovery.md) |
| 02 | Força bruta (RDP/SMB/SSH) | `T1110` | Windows `4625` / `auth.log` | Planejado | — |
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
│       └── agent-localfile-pfirewall.xml
├── detections/
│   └── wazuh/
│       ├── README.md                  # Instalação, validação no wazuh-logtest e notas de tuning
│       ├── windows-firewall_rules.xml # Regra customizada 100510 (T1046)
│       └── amostra-pfirewall.log      # Linhas de amostra para teste no wazuh-logtest
├── scenarios/
│   ├── _template-relatorio-incidente.md
│   └── 01-t1046-network-service-discovery.md
└── evidence/                          # Prints sanitizados e saídas do nmap
```

## Principais aprendizados até aqui

- **Visibilidade "antes vs. depois" revela lacunas reais:** um `nmap -sS -p-` completo contra `DC01` e `WIN11-CLI01` não gerou **nenhum** Sysmon Event ID 3 nem alerta no Wazuh na Rodada 1, porque pacotes `SYN` descartados ou sem conexão estabelecida não aparecem nesse canal.
- **Testar no `wazuh-logtest` antes de escrever decoder:** o Wazuh já possui decoder nativo para o `pfirewall.log` (`windows-firewall`) e regra nativa `4101` (que usa `<options>no_log</options>` — não grava alerta, mas alimenta regras de correlação).
- **Log do Windows Firewall é fonte parcial contra scan:** mesmo com log de descartes ativo via GPO, ~65 mil portas filtradas por host geraram apenas 8 linhas `DROP` no `DC01` e 18 no `WIN11-CLI01`, fazendo a regra nativa `4151` não disparar e comprovando a necessidade de sensor de rede (Suricata).
- **Sincronização de relógio é pré-requisito para correlação:** no início do lab, o `DC01` estava ~5 horas adiantado; corrigir horário e fuso antes dos ataques evitou divergências graves na linha do tempo.
- **Falsos positivos fazem parte da rotina de SOC:** a instalação legítima do Sysmon via PowerShell e a tarefa nativa `SilentCleanup` (`cleanmgr.exe` criando DLLs temporárias, gerando 28 alertas nível 15 no `DC01`) viraram casos reais documentados para a Fase 4 de tuning.

## Escopo e uso responsável

Todos os testes e ataques descritos neste repositório são executados exclusivamente contra as máquinas virtuais deste laboratório, em rede virtual isolada (`10.10.10.0/24`), para fins educacionais e de estudo em Blue Team / SOC. Não utilize essas técnicas contra sistemas sem autorização explícita.

## Autor

**Murilo Eidy Menin Asano** — [LinkedIn](https://www.linkedin.com/in/murilo-eidy) · [GitHub (@Eidyyy)](https://github.com/Eidyyy)
