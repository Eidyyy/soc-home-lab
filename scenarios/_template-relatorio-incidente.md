# Cenário XX: [nome do cenário]

| Campo | Valor |
|---|---|
| Data da execução | AAAA-MM-DD |
| Técnica (MITRE ATT&CK) | TXXXX.XXX: [nome] |
| Origem | `KALI01` (10.10.10.66) |
| Alvo | [VM, usuário ou serviço] |
| Ferramenta usada | [ex.: Nmap, Hydra, Impacket, Atomic Red Team] |
| Severidade avaliada | Baixa / Média / Alta / Crítica |

## 1. Resumo

Em 2 ou 3 frases: o que foi feito, o que foi detectado e qual o resultado.

## 2. Execução do ataque

Comandos usados (sem credenciais reais) e o que cada um faz.

```
# comando 1
```

## 3. Linha do tempo (UTC-3)

| Horário | Evento | Fonte |
|---|---|---|
| HH:MM:SS | | |

## 4. Detecção

- **Alerta disparado:** regra, ID e nível no Wazuh (ou "nenhum").
- **Eventos relevantes:** IDs do Windows / Sysmon / Suricata que apareceram.
- **O que o SIEM não pegou:** lacunas encontradas.

## 5. Análise

Como você chegou da primeira evidência à conclusão. Mostre o raciocínio, inclusive o que parecia suspeito mas era ruído.

## 6. Indicadores de comprometimento (IOCs)

| Tipo | Valor |
|---|---|
| IP | |
| Usuário | |
| Processo / hash | |

## 7. Resposta e recomendações

- Contenção que seria feita
- Correção ou hardening recomendado
- Regra de detecção criada ou ajustada (link para `detections/`)

## 8. Evidências

Prints e trechos de log em `evidence/` (sanitizados).

## 9. Lições aprendidas

O que mudou na sua forma de investigar depois deste cenário.
