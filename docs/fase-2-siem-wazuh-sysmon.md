# Fase 2: SIEM (Wazuh), Sysmon e telemetria de endpoints

Com a infraestrutura Active Directory pronta, a Fase 2 concentrou a telemetria dos hosts Windows em um SIEM centralizado (**Wazuh `4.14.10`** no `SIEM01`), instalou o **Sysmon** nos dois endpoints e validou a chegada de eventos de segurança e de auditoria avançada no dashboard.

---

## 1. Instalação e preparação do `SIEM01`

| Item | Configuração |
|---|---|
| Hostname / IP | `SIEM01` / `10.10.10.30` (`ens33` na `VMnet2`) + `ens36` NAT temporária para instalação |
| Sistema operacional | Ubuntu Server 26.04.1 LTS |
| Memória / Disco | 6 GB RAM / volume LVM expandido de 24 GB para **48 GB** (`lvextend -r -l +100%FREE`) |
| Stack SIEM | Wazuh `4.14.10` all-in-one (Manager, Indexer e Dashboard) |
| Acesso ao dashboard | `https://10.10.10.30` a partir do adaptador host-only (`10.10.10.1`) |

Durante a configuração de rede do `SIEM01`, foram corrigidos detalhes de sintaxe/permissão no `netplan` (`chmod 600`) e o particionamento LVM padrão do Ubuntu Server, que alocava apenas metade do disco virtual disponível (ver [`docs/troubleshooting.md`](troubleshooting.md)).

---

## 2. Implantação dos agentes Windows (`DC01` e `WIN11-CLI01`)

Como `DC01` e `WIN11-CLI01` operam isolados na `VMnet2` (sem internet direta), o instalador do agente Wazuh foi servido temporariamente via HTTP a partir do próprio `SIEM01` e instalado nos dois hosts Windows.

| Agent ID | Nome | IP | Sistema operacional | Versão do agente | Status |
|---|---|---|---|---|---|
| `001` | `WIN11-CLI01` | `10.10.10.100` | Microsoft Windows 11 Pro (`10.0.26200.6584`) | `v4.14.10` | Active |
| `002` | `DC01` | `10.10.10.10` | Microsoft Windows Server 2022 Standard Evaluation (`10.0.20348.587`) | `v4.14.10` | Active |

![Agentes ativos no Wazuh Dashboard](../evidence/fase2/fase2-siem01-agentes-ativos.png)
*Evidência: tela `Endpoints` do Wazuh Dashboard confirmando os dois agentes Windows (`WIN11-CLI01` e `DC01`) conectados e ativos na versão `v4.14.10`.*

---

## 3. Sysmon (configuração SwiftOnSecurity) e coleta pelo Wazuh

O **Sysmon** foi instalado no `DC01` e no `WIN11-CLI01` utilizando o perfil comunitário da **SwiftOnSecurity**, que filtra ruído trivial e registra eventos de alto valor para investigação (criação de processos, conexões de rede, criação de arquivos executáveis/DLLs, alterações no registro, acesso a processos como LSASS, etc.).

Em ambos os agentes, o canal `Microsoft-Windows-Sysmon/Operational` foi configurado no `ossec.conf` com `<log_format>eventchannel</log_format>` para encaminhamento ao `SIEM01`.

### Validação da telemetria Sysmon no Wazuh

Filtrando por `rule.groups: sysmon` em `Threat Hunting → Events`, confirmou-se o recebimento dos eventos do Sysmon no `SIEM01` (68 eventos na janela de instalação/validação em `2026-11-19`).

![Validação de eventos Sysmon no Wazuh](../evidence/fase2/fase2-siem01-sysmon-validacao.png)
*Evidência: `Threat Hunting → Events` filtrando `rule.groups: sysmon` no `WIN11-CLI01` (68 hits), mostrando regras como `92205` (nível 9), `92066` (nível 4), `92021` (nível 3) e `92031` (nível 3) disparadas durante a própria instalação via PowerShell.*

---

## 4. Validação da auditoria avançada (`GPO-SOC-Auditoria-Avancada`)

Com a `GPO-SOC-Auditoria-Avancada` aplicada, foi realizado um teste controlado de logon com senha incorreta para validar a chegada do **Event ID 4625** (*An account failed to log on*) no Wazuh, além da visão consolidada no painel de `Threat Hunting`.

![Visão geral de Threat Hunting no Wazuh](../evidence/fase2/fase2-siem01-threat-hunting-overview.png)
*Evidência: `Threat Hunting → Dashboard` no `SIEM01` (em `2026-11-19`) com 5.076 eventos nas últimas 24 h, incluindo 4 `Authentication failure`, 936 `Authentication success`, distribuição por técnicas do MITRE ATT&CK e distribuição entre `DC01`, `WIN11-CLI01` e `siem01`.*

---

## 5. Primeiros casos reais de falsos positivos (material para Fase 4 — Tuning)

Logo após ligar o Sysmon e os alertas no SIEM, surgiram dois casos clássicos de falso positivo em ambientes Windows, registrados para tratamento posterior na Fase 4:

1. **Instalação administrativa via PowerShell (`WIN11-CLI01`):** durante a instalação do próprio Sysmon, o Wazuh disparou as regras `92205` (nível 9 — *Powershell process created an executable file in Windows root folder*), `92066` (nível 4), `92021` e `92031` (nível 3) — comportamento esperado de atividade legítima de administrador.
2. **Tarefa agendada `SilentCleanup` (`DC01`):** em `2026-11-23`, o `DC01` gerou **28 alertas de nível 15** relacionados ao processo `C:\Windows\system32\cleanmgr.exe` criando DLLs temporárias em `AppData\Local\Temp` (Sysmon Event ID 11). A investigação confirmou tratar-se da tarefa nativa benigna `SilentCleanup` do Windows.

![Falso positivo SilentCleanup no DC01](../evidence/fase2/fase2-siem01-dc01-silentcleanup-fp.png)
*Evidência: tela `Discover` filtrando `rule.level: 15 to +∞` no `DC01` (28 hits): `cleanmgr.exe` gravando DLLs em `AppData\Local\Temp` (Sysmon Event ID 11). Note também a diferença de +5 h no campo `data.win.eventdata.utcTime` (`19:59:22` vs. timestamp do Wazuh `11:59:23` UTC-3), evidência do desalinhamento de relógio do `DC01` corrigido no dia seguinte (`2026-11-24`).*

---

## 6. Marcos concluídos na Fase 2

- Wazuh `4.14.10` operacional no `SIEM01` com disco LVM expandido.
- Agentes `WIN11-CLI01` (`001`) e `DC01` (`002`) ativos e enviando eventos Windows + Sysmon.
- Auditoria avançada validada no dashboard.
- Snapshots `fase2-sysmon-ok` criados com todas as VMs desligadas antes de iniciar a Fase 3 (ataques).
