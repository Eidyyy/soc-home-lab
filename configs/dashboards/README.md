# Dashboards versionados como código (`configs/dashboards/`)

Painéis de SOC / Observabilidade desenvolvidos na **Fase 5** do **SOC Home Lab** e exportados em formato versionável (*Dashboard-as-Code*) para reprodutibilidade completa.

| Arquivo | Plataforma | Versão validada | Painéis | Papel na arquitetura |
|---|---|---|---|---|
| [`wazuh-soc-dashboard.ndjson`](wazuh-soc-dashboard.ndjson) | Wazuh Dashboard (OpenSearch Dashboards) | `2.19.6` (Wazuh `4.14.10`) | 11 painéis + 1 dashboard (`12` objetos) | **Principal (operação diária de SOC):** KPIs executivos, evolução temporal por agente, distribuição por agente e faixa de severidade, táticas/técnicas MITRE ATT&CK, tabela de regras de **análise heurística (`100510–100574`)**, busca salva de eventos heurísticos + Active Response (`651`/`652`) e exportação de relatório consolidado (*Reporting*). |
| [`grafana-soc-dashboard.json`](grafana-soc-dashboard.json) | Grafana OSS + plugin `grafana-opensearch-datasource` | Grafana `13.4.0` + plugin `v2.34.9` | 11 painéis (tema dark SOC/NOC) | **Complementar (métricas executivas):** cards KPI com sparkline, série temporal comparando volume geral vs. alta severidade (`rule.level >= 8`) vs. regras heurísticas (`1005xx`), donut de agentes, barras gradientes MITRE ATT&CK, painel LCD das regras heurísticas, gráfico de barras por `rule.level` e tabela consolidada por descrição. |

---

## Como importar no Wazuh Dashboard (`https://10.10.10.30`)

1. Acesse **☰ → Dashboards Management → Saved objects**.
2. Clique em **Import** e selecione [`wazuh-soc-dashboard.ndjson`](wazuh-soc-dashboard.ndjson).
3. Marque **Automatically overwrite conflicts** → **Import** → **Done**.
4. Abra **☰ → Dashboards → `CyberLab SOC — Operações, Análise Heurística & MITRE ATT&CK`** e ajuste o seletor de tempo (ex.: `Last 30 days`).
5. Opcionalmente, utilize **Reporting → Generate PDF / PNG** no topo direito para gerar o relatório executivo de página única.

*(Pré-requisito: `index-pattern` padrão `wazuh-alerts-*` presente no Wazuh Dashboard.)*

---

## Como importar no Grafana OSS (`http://10.10.10.30:3000`)

1. Instale o plugin oficial OpenSearch no `SIEM01`:
   ```bash
   sudo grafana cli --homepath /usr/share/grafana plugins install grafana-opensearch-datasource
   sudo systemctl restart grafana-server
   ```
2. Em **☰ → Connections → Data sources → Add data source → OpenSearch**, configure:
   - **Name:** `Wazuh OpenSearch`
   - **URL:** `https://127.0.0.1:9200`
   - **Basic auth:** habilitado (`admin` + senha local do Wazuh Indexer — nunca versionada)
   - **Skip TLS Verify:** habilitado *(certificado autoassinado local)*
   - **Index name:** `wazuh-alerts-*` · **Pattern:** `No pattern` · **Time field name:** `timestamp` (ou `@timestamp`)
   - Clique em **Get Version and Save** → **Save & test** (`Index OK. Time field name OK.`).
3. Em **☰ → Dashboards → New → Import**, faça upload de [`grafana-soc-dashboard.json`](grafana-soc-dashboard.json), associe ao datasource **`Wazuh OpenSearch`** e clique em **Import**.
