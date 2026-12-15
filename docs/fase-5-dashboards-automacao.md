# Fase 5: Evolução — Automação (*Detection-as-Code*), Active Response (SOAR) e Dashboards de SOC

Encerrando o ciclo do **SOC Home Lab**, a Fase 5 levou o ambiente do estágio de detecção validada e calibrada (Fases 3 e 4) para uma operação de SOC madura e reproduzível, estruturada em quatro pilares:

1. **Automação & *Detection-as-Code* (`scripts/`):** health-check do ambiente, deploy seguro das regras XML com backup/validação/rollback automático e suíte automatizada de regressão no `wazuh-logtest` (`11 PASS / 0 FAIL`).
2. **Active Response controlado (SOAR básico no Wazuh):** bloqueio temporário automático (`firewall-drop`, `60 s`) contra força bruta SSH (`5763`) na `WEB01`, com *whitelist* explícita protegendo o host administrativo (`10.10.10.1`), o `DC01` (`10.10.10.10`) e o `SIEM01` (`10.10.10.30`), validado ao vivo do bloqueio (`100% packet loss`) ao desbloqueio automático (`60,014 s`).
3. **Smoke Test ponta a ponta (*Purple Team*):** script controlado no `KALI01` com dupla trava de segurança validando `T1046` (`100519` + `100520`) e `T1048.003` (`100570` + `100571`) em `4 segundos`.
4. **Dashboards & Relatórios (*Dashboard-as-Code*):** painel operacional completo no **Wazuh Dashboard (OpenSearch Dashboards `2.19.6`)** com exportação de relatório consolidado, somado a um painel executivo dark complementar no **Grafana OSS `13.4.0`** conectado ao Wazuh Indexer local via `grafana-opensearch-datasource v2.34.9`.

---

## 1. Automação & *Detection-as-Code* (`SIEM01`)

Foram criados três scripts operacionais versionados em [`scripts/`](../scripts/README.md):

- **[`scripts/lab-healthcheck.sh`](../scripts/lab-healthcheck.sh):** audita relógio/fuso (`America/Sao_Paulo`), serviços (`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard` e `grafana-server`), disco LVM (`56%` usado, `20G` livres), RAM (`2,9 Gi` disponíveis de `5,2 Gi`), presença e sintaxe dos `8` XMLs customizados, agentes conectados (`4 Active, 0 Disconnected`) e saúde de ingestão (`0` alertas de fila cheia `202`/`203`).
- **[`scripts/test-rules.sh`](../scripts/test-rules.sh):** executa `wazuh-analysisd -t` seguido de **`10` casos isolados no `/var/ossec/bin/wazuh-logtest`** em memória (sem poluir o Dashboard), divididos entre casos **positivos (`POS`)** das regras de **análise heurística** (`100510`, `100520`, `100521`, `100530`, `100570`, `100571`) e casos **negativos / anti-regressão (`NEG`)** da Fase 4 (`DROP UDP` em `4101`, `100580` Spotify P2P, `100581` SSH admin `10.10.10.1` vs. `100519` para `10.10.10.66`). Resultado: **`11 PASS | 0 FAIL`**.
- **[`scripts/deploy-rules.sh`](../scripts/deploy-rules.sh):** cria backup com timestamp em `/var/ossec/backup/cyberlab-rules-YYYYMMDD-HHMMSS`, instala os `8` XMLs com `wazuh:wazuh` / `660`, valida via `wazuh-analysisd -t` (com **rollback automático** em caso de erro) e reinicia o `wazuh-manager`.

![Health-check do SIEM01](../evidence/fase5/fase5-siem01-healthcheck.png)
*Evidência: execução do `lab-healthcheck.sh` no `SIEM01` (`17 OK | 1 WARN | 0 FAIL`), confirmando fuso `America/Sao_Paulo`, serviços ativos, disco/RAM saudáveis, 8 XMLs íntegros e os 4 agentes (`siem01`, `WIN11-CLI01`, `DC01`, `WEB01`) ativos. O único `[WARN]` foi investigado (`grep 'ERROR:'`) e tratava-se de um erro histórico de `2026/12/01` combinado com `binary file matches` — ajustado em seguida no script para `grep -ac`.*

![Suíte de testes de regressão e deploy seguro](../evidence/fase5/fase5-siem01-test-rules-e-deploy.png)
*Evidência: suíte `test-rules.sh` fechando `11 PASS | 0 FAIL` em memória isolada, seguida pelo backup automático (`/var/ossec/backup/cyberlab-rules-20261215-083314`) e instalação dos 8 XMLs pelo `deploy-rules.sh`.*

![Validação final do deploy e reinício do wazuh-manager](../evidence/fase5/fase5-siem01-deploy-ok.png)
*Evidência: `wazuh-analysisd -t` aprovado sem erros e `wazuh-manager` reiniciado e ativo.*

---

## 2. Active Response controlado (SOAR básico no Wazuh)

### Desenho e decisão técnica (`5763` vs. Suricata)
O binário nativo `/var/ossec/active-response/bin/firewall-drop` do Wazuh `4.14.10` extrai o IP atacante do campo estático **`data.srcip`** (sem underscore), enquanto eventos JSON do Suricata populam `data.src_ip`. Por isso, a resposta ativa foi vinculada à regra nativa **`5763`** (*sshd: brute force*, nível `10`, `T1110`) com `<location>local</location>` e `<timeout>60</timeout>` — bloqueando temporariamente apenas no host afetado (`WEB01`, via `iptables`) e revertendo automaticamente após `60 s`.

Para eliminar qualquer risco de *lockout* administrativo, foram adicionados os três endereços críticos em `<white_list>` dentro de `<global>` no `/var/ossec/etc/ossec.conf` do `SIEM01` (bloco versionado em [`configs/wazuh/manager-active-response.xml`](../configs/wazuh/manager-active-response.xml)):
- `10.10.10.1` (host Windows de administração)
- `10.10.10.10` (`DC01`)
- `10.10.10.30` (`SIEM01`)

![Configuração do Active Response no ossec.conf do SIEM01](../evidence/fase5/fase5-siem01-active-response-config.png)
*Evidência: bloco `<active-response>` (`firewall-drop`, `local`, `rules_id=5763`, `timeout=60`) aplicado em `/var/ossec/etc/ossec.conf` no `SIEM01`.*

### Validação ao vivo (`2026-12-15` — `KALI01` → `WEB01`)

A partir do `KALI01` (`10.10.10.66`), foi executada uma rajada controlada de `12` credenciais fictícias contra o SSH da `WEB01` (`10.10.10.20:22`), gerando a seguinte cadeia cronológica comprovada em 3 hosts:

| Horário (`UTC-3`) | Host / Fonte | Evento comprovado |
|---|---|---|
| `09:42:11` | `KALI01` | Início da rajada controlada `hydra` (`12` tentativas fictícias contra `root@10.10.10.20:22`). |
| `09:42:12.834` | `WEB01` / `SIEM01` | Suricata dispara **`100521`** (nível `8`, `T1110.001` — `ET SCAN LibSSH ... BruteForce`). |
| `09:42:18.833` | `WEB01` / `SIEM01` | Agente Linux (`journald`) dispara **`5763`** (nível `10`, `T1110` — `sshd: brute force`, `srcip=10.10.10.66`). |
| `09:42:19` | `WEB01` (`active-responses.log`) | `firewall-drop` executa **`"command":"add"`** para `"keys":["10.10.10.66"]` (**~1 s** após detecção). |
| `09:42:20.826` | `SIEM01` (`alerts.json`) | Alerta **`651`** (nível `3`): *Host Blocked by firewall-drop Active Response* (`10.10.10.66`). |
| `09:42:38.841` | `WEB01` / `SIEM01` | Regra heurística **`100530`** (nível `8`, OpenSSH `PerSourcePenalties`) também registrada. |
| `09:42:52`–`09:42:58` | `KALI01` / `WEB01` | `ping -c 3 10.10.10.20` do `KALI01` resulta em **`100% packet loss`** (3 enviados, 0 recebidos — bloqueio efetivo no `iptables`). |
| `09:43:20` | `WEB01` (`active-responses.log`) | `firewall-drop` executa **`"command":"delete"`** removendo a regra `DROP` do `iptables` automaticamente. |
| `09:43:20.840` | `SIEM01` (`alerts.json`) | Alerta **`652`** (nível `3`): *Host Unblocked by firewall-drop Active Response* (**`60,014 s`** após a `651`). |

![Bloqueio efetivo no KALI01 (100% packet loss)](../evidence/fase5/fase5-kali01-active-response-bloqueio.png)
*Evidência: execução controlada no `KALI01` seguida imediatamente de `ping -c 3 10.10.10.20` com `100% packet loss` durante a janela de bloqueio.*

![Log de execução add/delete na WEB01](../evidence/fase5/fase5-web01-active-responses-log.png)
*Evidência: `/var/ossec/logs/active-responses.log` na `WEB01` registrando `"command":"add"` (`09:42:19`) e `"command":"delete"` (`09:43:20`), com `iptables` limpo após o timeout.*

![Cadeia de alertas 100521, 5763, 651, 100530 e 652 no SIEM01](../evidence/fase5/fase5-siem01-alertas-active-response.png)
*Evidência: extração de `alerts.json` no `SIEM01` comprovando a sequência `100521 → 5763 → 651 → 100530 → 652` com intervalo exato de `60,014 s` entre bloqueio e desbloqueio.*

![Linha do tempo do Active Response no Wazuh Dashboard](../evidence/fase5/fase5-wazuh-active-response-timeline.png)
*Evidência: visão cronológica no Threat Hunting do Wazuh Dashboard exibindo `651` (Host Blocked), `100530`, os pings `86601` descartados durante o bloqueio e `652` (Host Unblocked).*

---

## 3. Smoke Test Ponta a Ponta (*Purple Team*)

O script [`scripts/smoke-test-lab.sh`](../scripts/smoke-test-lab.sh) automatiza uma validação rápida de telemetria no `KALI01` com **dupla trava de segurança** (exige IP `10.10.10.66` na `VMnet2` + confirmação manual `SIM`).

Na primeira execução (`10:00:11`–`10:00:15`), as portas `5801` e `5900` (VNC) não dispararam `ET SCAN` porque a assinatura `sid:2002910` possui *threshold* de 5 pacotes, mantendo apenas `2× 100519` (`3306` e `1433`). Substituindo por `3306, 1433, 1521, 5432` (MySQL, MSSQL, Oracle e PostgreSQL — todas com disparo no 1º pacote `SYN`), a 2ª execução (`10:03:53`–`10:03:57`, **`4 s`**) validou **quatro regras heurísticas simultaneamente**:
- **`100519`** (nível `5`, `T1046`): `3306` (`10:03:53.210`), `1433` (`10:03:55.199`) e `5432` (`10:03:57.205`);
- **`100520`** (nível `10`, `T1046`): correlação heurística de varredura (`10:03:55.199`);
- **`100571`** (nível `10`, `T1048.003`): `ET HUNTING curl User-Agent to Dotted Quad` (`10:03:57.206`);
- **`100570`** (nível `8`, `T1048.003`): HTTP `POST /smoke-test` para IP literal via `curl/8.21.0` (`10:03:57.248`).

![Execução do smoke-test-lab.sh no KALI01](../evidence/fase5/fase5-kali01-smoke-test.png)
*Evidência: execução do `smoke-test-lab.sh` no `KALI01` com dupla trava de segurança e validação das 4 portas + HTTP POST sintético em 4 segundos.*

![Alertas do smoke test confirmados no SIEM01](../evidence/fase5/fase5-siem01-smoke-test-alertas.png)
*Evidência: `alerts.json` no `SIEM01` confirmando o disparo imediato de `100519`, `100520` (nível `10`) e `100570` (nível `8`).*

![Alertas do smoke test no Wazuh Dashboard](../evidence/fase5/fase5-wazuh-smoke-test-dashboard.png)
*Evidência: visualização no Threat Hunting exibindo `100519`, `100520`, `100571` e `100570` correlacionados na janela de 4 segundos.*

---

## 4. Dashboards & Relatórios (*Dashboard-as-Code*)

Ambos os dashboards foram construídos de forma reproduzível e versionados em [`configs/dashboards/`](../configs/dashboards/README.md).

### 4.1 Wazuh Dashboard (OpenSearch Dashboards `2.19.6` — Principal)

Importado em **Dashboards Management → Saved objects** a partir de [`configs/dashboards/wazuh-soc-dashboard.ndjson`](../configs/dashboards/wazuh-soc-dashboard.ndjson), o painel **`CyberLab SOC — Operações, Análise Heurística & MITRE ATT&CK`** reúne `11` visualizações sobre o `index-pattern` `wazuh-alerts-*` (janela de 30 dias cobrindo todo o ciclo do lab: **`39.417` alertas totais**, **`2.195` alertas nível >= 8**, **`194` detecções heurísticas `1005xx`** e **`4` ações de Active Response `651`/`652`**), incluindo exportação de relatório consolidado pelo módulo nativo *Reporting*.

![Wazuh Dashboard SOC — visão superior](../evidence/fase5/fase5-wazuh-dashboard-soc-topo.png)
*Evidência: parte superior do dashboard no Wazuh Dashboard (KPIs executivos, evolução temporal empilhada por agente, donut de agentes e gráficos MITRE ATT&CK de táticas e técnicas).*

![Wazuh Dashboard SOC — visão inferior](../evidence/fase5/fase5-wazuh-dashboard-soc-base.jpg)
*Evidência: parte inferior do dashboard exibindo a tabela de regras de análise heurística (`100510–100574`), distribuição por faixa de severidade e a busca salva detalhada de eventos heurísticos + Active Response.*

![Relatório consolidado exportado pelo OpenSearch Dashboards Reporting](../evidence/fase5/fase5-wazuh-dashboard-relatorio-completo.jpg)
*Evidência: relatório executivo de página completa gerado diretamente pelo botão `Reporting` do Wazuh Dashboard.*

### 4.2 Grafana OSS `13.4.0` (Complementar no `SIEM01`)

Instalado no próprio `SIEM01` (mantendo ~`2,8 Gi` de RAM livre e `20 G` de disco livre) usando a placa NAT temporária `ens36` apenas durante a instalação do pacote oficial e do plugin **`grafana-opensearch-datasource v2.34.9`** (`grafana cli --homepath /usr/share/grafana plugins install grafana-opensearch-datasource`), e reconectado ao isolamento total (`ens33` `10.10.10.30/24` exclusiva) imediatamente após o setup.

Conectado ao Wazuh Indexer local (`https://127.0.0.1:9200`, índice `wazuh-alerts-*`), o dashboard dark [`configs/dashboards/grafana-soc-dashboard.json`](../configs/dashboards/grafana-soc-dashboard.json) complementa o Wazuh Dashboard com cards KPI com *sparkline*, série temporal comparativa (Total vs. Nível >= 8 vs. Heurísticas `1005xx`), barras gradientes MITRE ATT&CK, painel LCD das regras heurísticas, gráfico de barras verticais por `rule.level` (usando transformação nativa `convertFieldType` para string) e tabela resumida por descrição.

![Instalação do Grafana OSS 13.4.0 e isolamento de rede no SIEM01](../evidence/fase5/fase5-siem01-grafana-instalado.png)
*Evidência: `grafana-server` ativo (`v13.4.0`), `ip -br a` confirmando placa NAT desconectada (`ens33` única ativa) e Wazuh Indexer respondendo localmente em `127.0.0.1:9200`.*

![Dashboard Grafana SOC — visão superior](../evidence/fase5/fase5-grafana-soc-topo.jpg)
*Evidência: painel executivo dark no Grafana OSS `13.4.0` (KPIs com sparkline, série temporal comparativa, distribuição por agente e top táticas/técnicas MITRE ATT&CK).*

![Dashboard Grafana SOC — visão inferior](../evidence/fase5/fase5-grafana-soc-base.jpg)
*Evidência: painel LCD das regras de análise heurística (`100510–100574`), gráfico de barras por nível de severidade (`rule.level`) e tabela consolidada de detecções/ações por descrição.*

---

## 5. Lições aprendidas na Fase 5

- **Isolamento de testes em memória (`wazuh-logtest`):** validar positivos (`POS`) e negativos (`NEG`) em sessões isoladas de `wazuh-logtest` permite auditar regressões em segundos sem gerar alertas falsos no SIEM nem sujar métricas de SOC.
- **Compatibilidade de campos no Active Response (`srcip` vs. `src_ip`):** o executável nativo `firewall-drop` exige `data.srcip` (decoders clássicos como `sshd`); eventos JSON como Suricata (`src_ip`) exigiriam script customizado ou mapeamento intermediário. Além disso, manter `<white_list>` explícita no `<global>` é obrigatório em qualquer implantação real para prevenir *self-DoS* / *lockout*.
- **Comportamento real de assinaturas IDS no *smoke test*:** assinaturas `ET SCAN` podem ter *threshold* interno de múltiplos pacotes (como `sid:2002910` VNC); escolher portas com disparo unitário (`3306`, `1433`, `1521`, `5432`) garantiu validação determinística da `100520` em `4 s`.
- **Particularidades práticas do Grafana `13.4.0` + OpenSearch `2.19.6`:** o comando `grafana-cli` legado foi substituído por `grafana cli --homepath /usr/share/grafana`; agregações `terms` sem `date_histogram` devolvem formato tabular (exigindo `reduceOptions.values = true` nos painéis `piechart`/`bargauge`); e o painel `barchart` exige conversão de campos numéricos (`rule.level`) para string via `convertFieldType`.
