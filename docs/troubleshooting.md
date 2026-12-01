# Troubleshooting: problemas reais enfrentados e resolvidos

Este documento reúne os erros e comportamentos inesperados encontrados durante a montagem e os testes do laboratório, junto com a causa observada e a solução aplicada.

---

## 1. Infraestrutura, VMware e SO

### Windows Server voltava para a tela do instalador após reiniciar
- **Sintoma:** ao reiniciar durante a instalação do Windows Server 2022, a VM voltava ao menu inicial do instalador.
- **Causa:** boot pelo CD/ISO ainda conectado ao pressionar tecla em *"Press any key to boot from CD or DVD..."*.
- **Solução:** não pressionar nenhuma tecla durante os reboots intermediários e desconectar a ISO na configuração da VM assim que a instalação termina.

### VM movida de pasta no SSD
- **Sintoma:** ao mover os arquivos de uma VM para pasta própria e ligá-la novamente, o VMware pergunta se ela foi movida ou copiada.
- **Solução:** escolher sempre **"I moved it"** para preservar o endereço MAC da interface de rede e não quebrar reservas/leases DHCP nem a associação de rede.

### `netplan` e espaço em disco no `SIEM01` (Ubuntu Server 24.04)
- **Sintomas:**
  1. Arquivo de rede aberto no caminho errado (sem a barra inicial `/etc/netplan/...`).
  2. Erro de parse YAML por falta de espaço em `version: 2`.
  3. Aviso de permissão excessiva ao aplicar `netplan apply`.
  4. Volume raiz LVM usando apenas 24 GB dos 48 GB do disco virtual.
- **Soluções:**
  - Corrigir a indentação/espaçamento YAML e restringir permissão com `sudo chmod 600 /etc/netplan/*.yaml`.
  - Expandir o volume lógico LVM e o sistema de arquivos online com:
    ```bash
    sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
    ```

---

## 2. Active Directory e relógio

### `dcdiag` reprovou `DFSREvent` logo após promover o `DC01`
- **Sintoma:** ao rodar `dcdiag` imediatamente após a promoção do `DC01`, apenas o teste `DFSREvent` falhou, com eventos `1202` e `6104` no log do DFSR.
- **Análise e solução:** os compartilhamentos `SYSVOL` e `NETLOGON` estavam íntegros e o ambiente possui apenas um controlador de domínio. Após a estabilização inicial do serviço, o erro deixou de ocorrer.

### Relógio do `DC01` ~5 horas adiantado
- **Sintoma:** eventos do Sysmon anteriores a `2026-11-24` apresentavam `utcTime` ~5 horas à frente do horário real (enquanto o `timestamp` gerado pelo Wazuh no `SIEM01` estava correto).
- **Solução:** horário e fuso (`UTC-3`) padronizados em todas as VMs em `2026-11-24`.
- **Lição:** sempre conferir relógio e fuso de **todas** as VMs antes de executar um cenário de ataque e correlacionar eventos.

---

## 3. Telemetria do Windows Firewall e Wazuh (Cenário T1046)

### GPO de log do firewall parecia não estar aplicada no `netsh`
- **Sintoma:** mesmo após aplicar a `GPO-SOC-Firewall-Log`, o comando `netsh advfirewall show allprofiles logging` continuava exibindo `Disable` e tamanho `4096` KB.
- **Causa:** `netsh` consultava a loja local em vez da política efetiva resultante das GPOs.
- **Solução:** consultar a loja ativa (*ActiveStore*) via PowerShell:
  ```powershell
  Get-NetFirewallProfile -PolicyStore ActiveStore |
    Select-Object Name, Enabled, LogAllowed, LogBlocked, LogMaxSizeKilobytes
  ```
  A saída confirmou `LogAllowed: True`, `LogBlocked: True` e `LogMaxSizeKilobytes: 32767`.

### `DC01` não criava o arquivo `pfirewall.log`
- **Sintoma:** mesmo com a GPO ativa no `ActiveStore`, nenhum arquivo `pfirewall.log` era gravado no `DC01`.
- **Causa:** o diretório `C:\Windows\System32\LogFiles\Firewall\` não existia no servidor.
- **Solução:** criar a pasta manualmente; o arquivo `pfirewall.log` passou a ser gravado imediatamente.

### Decoder customizado do `pfirewall.log` era ignorado pelo Wazuh
- **Sintoma:** um decoder customizado criado para o `pfirewall.log` não entrava em ação.
- **Causa:** o Wazuh já possui um decoder **nativo** (`windows-firewall`, filho de `windows-date-format`) que casa primeiro com o formato do log, disparando a regra nativa `4101`.
- **Solução:** remover o decoder redundante e criar apenas a regra de correlação `100510` baseada em `<if_matched_sid>4101</if_matched_sid>`.
- **Lição:** testar sempre uma linha real no `/var/ossec/bin/wazuh-logtest` **antes** de escrever um decoder customizado.

### Regra nativa `4101` aparecia no `wazuh-logtest`, mas não gerava alerta no dashboard
- **Sintoma:** o `wazuh-logtest` mostrava `Alert to be generated` para a regra `4101`, mas a busca em `ossec-alerts-30.json` retornou **0** alertas da `4101`.
- **Causa:** em `0900-firewall_rules.xml`, a regra `4101` possui `<options>no_log</options>` (com o comentário *"We don't log firewall events, because they go to their own log file"*). O `wazuh-logtest` não aplica o efeito de `no_log`, mas o `wazuh-analysisd` em produção sim: processa o evento em memória para correlação, sem gravar alerta individual.
- **Solução:** comportamento esperado; utilizado justamente como gatilho interno para a regra `100510`.

### `Restart-Service WazuhSvc` falhava nos hosts Windows
- **Sintoma:** `Restart-Service WazuhSvc` retornava `"Cannot stop WazuhSvc"`.
- **Solução:** reiniciar o serviço usando:
  ```powershell
  net stop WazuhSvc
  net start WazuhSvc
  ```

### Busca de alertas de dias anteriores no `SIEM01`
- **Sintoma:** `alerts.json` não continha alertas de dias anteriores, e `zgrep` falhou ao tentar ler arquivos históricos.
- **Causa:** `/var/ossec/logs/alerts/alerts.json` guarda apenas o dia corrente; os dias anteriores ficam em `/var/ossec/logs/alerts/AAAA/Mês/ossec-alerts-DD.json` (no ambiente, sem extensão `.gz`).
- **Solução:** consultar diretamente com `grep` no arquivo `.json` do dia correspondente (ex.: `grep -c '"id":"100510"' /var/ossec/logs/alerts/2026/Nov/ossec-alerts-30.json`).
