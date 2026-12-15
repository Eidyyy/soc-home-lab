# Arquitetura do laboratório

## Visão geral

```mermaid
flowchart LR
  subgraph HOST["Host: Windows + VMware Workstation (32 GB RAM)"]
    subgraph LAN["VMnet2 · LAB-LAN · 10.10.10.0/24 (Host-only isolada)"]
      DC01["DC01<br/>AD DS, DNS, DHCP<br/>10.10.10.10"]
      CLI["WIN11-CLI01<br/>Windows 11 Pro<br/>10.10.10.100 (DHCP)"]
      WEB["WEB01<br/>Ubuntu 26.04 + Nginx + Suricata<br/>10.10.10.20"]
      SIEM["SIEM01<br/>Wazuh 4.14.10<br/>10.10.10.30"]
      KALI["KALI01<br/>Kali Linux (atacante)<br/>10.10.10.66"]
    end
  end
  CLI -- "agente Wazuh + Sysmon + pfirewall.log" --> SIEM
  DC01 -- "agente Wazuh + Sysmon + pfirewall.log" --> SIEM
  WEB -- "agente Wazuh + Suricata eve.json + Nginx" --> SIEM
  KALI -. "ataques simulados" .-> DC01
  KALI -. "ataques simulados" .-> CLI
  KALI -. "ataques simulados" .-> WEB
```

## Rede virtual (VMware Workstation)

| Item | Valor |
|---|---|
| Rede principal | `VMnet2`, tipo **Host-only**, nome lógico `LAB-LAN` |
| Sub-rede | `10.10.10.0/24` (sem gateway padrão na `VMnet2`) |
| DHCP do VMware | **Desativado** — quem distribui IPs na rede é o serviço DHCP do `DC01` |
| Adaptador virtual no host | Ativado (`10.10.10.1`), usado apenas para acessar o Wazuh Dashboard (`https://10.10.10.30`), o Grafana OSS (`http://10.10.10.30:3000`) e administração via SSH |
| Acesso à internet | Segunda placa temporária em `VMnet8` (NAT), usada apenas para instalar/atualizar pacotes e mantida desconectada/isolada nos cenários |
| Modo Bridge | Nunca utilizado |

## Plano de endereçamento

| Host | IP | Observação |
|---|---|---|
| Host (adaptador `VMnet2`) | `10.10.10.1` | Acesso administrativo ao dashboard do Wazuh e SSH nas VMs Linux |
| `DC01` | `10.10.10.10` | Estático. AD DS, DNS e servidor DHCP da rede |
| `WEB01` | `10.10.10.20` | Estático (`ens33` na `VMnet2`, DNS `10.10.10.10`, sem gateway; `ens34` NAT desconectada com `optional: true`) |
| `SIEM01` | `10.10.10.30` | Estático (`ens33` na `VMnet2`; `ens36` NAT temporária) |
| `KALI01` | `10.10.10.66` | Estático (`eth0` na `VMnet2`, DNS `10.10.10.10`, sem gateway) |
| `WIN11-CLI01` | `10.10.10.100` (faixa `.100`–`.150`) | DHCP entregue pelo escopo `LAB-LAN` no `DC01` |

Domínio Active Directory: `soclab.local` (NetBIOS: `SOCLAB`).

## Dimensionamento das VMs

O ambiente roda em um host com **32 GB de RAM** e SSD dedicado para as VMs (cada VM armazenada em pasta própria, discos em *thin provisioning*). O dimensionamento inicial foi pensado para um host de 16 GB; com 32 GB, foi possível dar folga ao `SIEM01` (6 GB) e adicionar a `WEB01` com Nginx + Suricata sem apertar o host.

| VM | SO | RAM atual | Disco | Observação |
|---|---|---|---|---|
| `DC01` | Windows Server 2022 Standard Evaluation (Desktop Experience) | 2 GB | 40 GB | AD DS, DNS, DHCP, agente Wazuh `v4.14.10` (`002`), Sysmon, GPOs |
| `WIN11-CLI01` | Windows 11 Pro | 4 GB | 50 GB | TPM virtual e Secure Boot ativos; agente Wazuh `v4.14.10` (`001`), Sysmon |
| `SIEM01` | Ubuntu Server 26.04.1 LTS | 6 GB *(pode voltar a 4 GB)* | 48 GB (LVM) | Wazuh `4.14.10` all-in-one (OpenSearch `2.19.6`) + Grafana OSS `13.4.0` (`3000/tcp`); volume LVM expandido de 24 para 48 GB |
| `WEB01` | Ubuntu Server 26.04.1 LTS (`resolute`) | 2 GB | 20 GB (18 GB LVM) | Nginx `1.28.3`, Suricata `8.0.3` (ET Open, `53.598` regras), agente Wazuh `v4.14.10` (`003`) |
| `KALI01` | Kali Linux (imagem oficial VMware, SHA256 verificado) | 2 GB | ~30 GB | `nmap 7.99`, `hydra`, `impacket` confirmados |

### Perfis de execução

| Perfil | VMs ligadas | RAM total das VMs |
|---|---|---|
| Base e monitoramento (Fases 1 e 2) | `DC01` + `WIN11-CLI01` + `SIEM01` | ~12 GB |
| Cenários de AD e endpoint | `DC01` + `WIN11-CLI01` + `SIEM01` + `KALI01` | ~14 GB |
| Cenários completos com sensor de rede (Fase 3 atual) | `DC01` + `WIN11-CLI01` + `SIEM01` + `KALI01` + `WEB01` | ~16 GB |

## Boas práticas operacionais adotadas no lab

- **Snapshots sempre com a VM desligada:** evita gravar o arquivo `.vmem` (memória RAM em disco) e reduz o risco de corrupção de estado do AD e do Wazuh. Todas as VMs são desligadas por dentro do SO; snapshots são gerenciados exclusivamente pelo *Snapshot Manager*.
- **Sincronização de relógio e fuso:** horário e fuso (`America/Sao_Paulo`, `UTC-3`) conferidos em todas as VMs antes de executar ataques e correlacionar logs.
- **Higiene de segredos:** nenhuma senha, chave privada ou `wazuh-passwords.txt` é versionada ou incluída na documentação.
- **Padrão de evidências:** capturas de tela sanitizadas seguem a convenção `evidence/faseN/faseN-host-descricao.png`.

## Decisões e limitações conhecidas

- **Sem firewall de perímetro dedicado (por enquanto):** o `KALI01` está na mesma sub-rede `10.10.10.0/24` dos alvos, simulando um adversário que já obteve presença na rede interna (*assumed breach*). Segmentação com pfSense/OPNsense fica como evolução futura.
- **Sensor de rede Suricata em host (`WEB01`):** o Suricata `8.0.3` monitora a interface `ens33` da `WEB01` com `HOME_NET: "[10.10.10.0/24]"` e `EXTERNAL_NET: "any"` (para cobrir ataques internos na mesma sub-rede). Eventos `flow` e `stats` foram desabilitados no `eve-log` para evitar sobrecarga no buffer do agente Wazuh durante varreduras massivas.
- **Laboratório de análise de malware separado:** a trilha futura de análise de malware ficará em um laboratório e repositório independentes, com isolamento próprio.

## Registro de decisões

| Data | Decisão | Motivo |
|---|---|---|
| 2026-11-16 | VMware Workstation + rede Host-only `VMnet2` + domínio `soclab.local` (AGDLP) | Isolamento confiável, snapshots fáceis e estrutura de AD próxima de ambiente corporativo |
| 2026-11-18 | Wazuh `4.14.10` all-in-one no `SIEM01` (Ubuntu Server `26.04.1 LTS`) | SIEM open source amplamente usado em SOC com suporte nativo a Windows, Sysmon, Suricata e MITRE ATT&CK |
| 2026-11-19 | Sysmon com configuração SwiftOnSecurity + GPO de auditoria avançada | Enriquecer a telemetria nativa do Windows com eventos de processo, rede, registro e criação de arquivos |
| 2026-11-24 | Acertar relógio e fuso de todas as VMs (`DC01` estava ~5 h adiantado) | Garantir correlação confiável entre ataques no `KALI01` e eventos no `SIEM01` |
| 2026-11-24 | Estruturar o cenário `T1046` em rodadas comparativas (Sysmon → Firewall → Suricata) | Demonstrar na prática a diferença de visibilidade entre cada camada de telemetria |
| 2026-11-30 | Usar decoder nativo `windows-firewall` e regra customizada `100510` sobre a `4101` | Evitar decoder redundante e aplicar **análise heurística** (`frequency="3"`, `timeframe="120"`, `different_dstport`) |
| 2026-12-01 | Manter a regra `100510` sem `ignore="60"` por enquanto | Preservar o alerta duplicado no `WIN11-CLI01` como caso documentado de tuning para a Fase 4 |
| 2026-12-01 | Implantar `WEB01` (Ubuntu `26.04.1 LTS` + Nginx `1.28.3` + Suricata `8.0.3` + agente Wazuh `4.14.10`) com `EXTERNAL_NET: "any"` | Adicionar visibilidade de rede em cenário *assumed breach* (`KALI01` na mesma sub-rede `10.10.10.0/24`) |
| 2026-12-02 | Desabilitar `flow` e `stats` no `eve.json` do Suricata e criar regras heurísticas `100519`/`100520` no Wazuh | Eliminar *queue overflow* do agente (`202`/`203`, causado por `66.323` eventos `flow`) e elevar alertas `ET SCAN` correlacionados para nível `10` com MITRE `T1046` |
| 2026-12-14 | Aplicar tuning cirúrgico em `tuning_fp_rules.xml` (`100580`–`100587`, `level="0"`) e `100509` (`TCP`) + `ignore="60"` na `100510` | Reduzir em `-45,5%` os alertas nível >= 6 (`5.484 → 2.987`) sobre o histórico real sem desabilitar nenhuma regra pai |
| 2026-12-15 | Habilitar Active Response (`firewall-drop`, `timeout=60`, `rules_id=5763`, `location=local`) com `<white_list>` para `10.10.10.1`, `.10` e `.30` | Demonstrar contenção automatizada (SOAR básico) reversível em força bruta SSH sem risco de *lockout* administrativo |
| 2026-12-15 | Implantar Grafana OSS `13.4.0` + `grafana-opensearch-datasource v2.34.9` no próprio `SIEM01` e versionar ambos os dashboards em `configs/dashboards/` | Complementar o Wazuh Dashboard (principal) com painel executivo dark sem exigir nova VM (~100 MB RAM) e adotar *Dashboard-as-Code* |
