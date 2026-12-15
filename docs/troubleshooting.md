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

### `netplan` e espaço em disco no `SIEM01` e `WEB01` (Ubuntu Server `26.04.1 LTS`)
- **Sintomas:**
  1. Arquivo de rede aberto no caminho errado (sem a barra inicial `/etc/netplan/...`).
  2. Erro de parse YAML por falta de espaço em `version: 2`.
  3. Aviso de permissão excessiva ao aplicar `netplan apply`.
  4. Volume raiz LVM usando apenas metade do disco virtual (`24 GB` de `48 GB` no `SIEM01`; `9,8 GB` de `20 GB` na `WEB01`).
  5. Configurar gateway `10.10.10.1` na interface `VMnet2` (`ens33`) competiria com o gateway da placa temporária NAT (`ens34`) durante a instalação.
  6. Desconectar a placa NAT (`ens34`) sem marcá-la como opcional no Netplan faz o `systemd-networkd-wait-online` aguardar timeout no boot.
- **Soluções:**
  - Manter a `ens33` (`VMnet2`) **sem gateway** e marcar `ens34` (NAT temporária) com `optional: true` no Netplan.
  - Restringir permissão com `sudo chmod 600 /etc/netplan/*.yaml`.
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
- **Solução:** horário e fuso (`America/Sao_Paulo`, `UTC-3`) padronizados em todas as VMs em `2026-11-24` (e replicados na `WEB01` via `timedatectl set-timezone America/Sao_Paulo`).
- **Lição:** sempre conferir relógio e fuso de **todas** as VMs antes de executar um cenário de ataque e correlacionar eventos.

---

## 3. Telemetria do Windows Firewall e Wazuh (Cenário T1046 — Rodada 2)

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
- **Sintoma:** `alerts.json` não continha alertas de dias anteriores.
- **Causa:** `/var/ossec/logs/alerts/alerts.json` guarda apenas o dia corrente; os dias anteriores ficam rotacionados em `/var/ossec/logs/alerts/AAAA/Mês/ossec-alerts-DD.json` (ou `.json.gz`).
- **Solução:** consultar com `grep` ou `zgrep` no arquivo do dia correspondente (ex.: `sudo zgrep -c "ET SCAN Suspicious inbound to mySQL" /var/ossec/logs/alerts/2026/Dec/ossec-alerts-01.json*`).

---

## 4. Sensor de rede Suricata e agente Linux (`WEB01` — Rodada 3)

### `EXTERNAL_NET: "!$HOME_NET"` impediria detecção de ataques internos (*assumed breach*)
- **Sintoma / Risco identificado:** no `/etc/suricata/suricata.yaml` padrão, `EXTERNAL_NET` vem definido como `"!$HOME_NET"`. Como o `KALI01` (`10.10.10.66`) está dentro de `HOME_NET` (`10.10.10.0/24`), regras `ET SCAN` escritas como `$EXTERNAL_NET any -> $HOME_NET any` não disparariam para varreduras internas.
- **Solução:** configurar `HOME_NET: "[10.10.10.0/24]"` e **`EXTERNAL_NET: "any"`** (além de ajustar `af-packet` de `eth0` para `ens33`), validando com `suricata -T`.

### `WARNING: (1958): Log file '/var/log/suricata/eve.json' is duplicated.` no agente Wazuh
- **Sintoma:** após inserir o bloco `<localfile>` do `eve.json` via `sed` em `/var/ossec/etc/ossec.conf`, o `ossec.log` exibiu aviso de arquivo de log duplicado.
- **Causa:** o `ossec.conf` do agente Linux contém mais de uma ocorrência de `</ossec_config>`, e o `sed` sem restrição de linha inseriu o bloco em todas elas.
- **Solução:** restaurar o backup e aplicar o `sed` apenas na última linha (`$s`), confirmando ocorrência única com `grep -n "eve.json" /var/ossec/etc/ossec.conf`.

### `Agent event queue is full` (regras `202` nível 7 e `203` nível 9) após `nmap -p-`
- **Sintoma:** ~60 segundos após o término do `nmap -sS -Pn -p-` contra a `WEB01` (`14:56:55`–`14:57:18`), o Wazuh disparou sequencialmente alertas `202` (*Agent event queue is 90% full*) e `203` (*Agent event queue is full. Events may be lost.*).
- **Diagnóstico com evidência:** a contagem de `event_type` no `/var/log/suricata/eve.json` (`jq -r '.event_type' ... | sort | uniq -c | sort -rn`) revelou **`66.323` eventos `flow`** e **`873` eventos `stats`** contra apenas **`19` eventos `alert`**. Quando os ~65.535 fluxos TCP do Nmap atingiram timeout (~60 s), o Suricata despejou todas as linhas `flow` de uma vez no `eve.json`, estourando o `<client_buffer>` padrão do agente Wazuh (`5.000` eventos / `500` EPS).
- **Solução:** comentar `- flow` e o bloco `- stats:` dentro de `eve-log` no `/etc/suricata/suricata.yaml` *(o Suricata mantém o rastreamento de fluxos na memória e grava estatísticas em `/var/log/suricata/stats.log` separado)*, validar com `suricata -T` e reiniciar o serviço.
- **Validação:** na Rodada 3b, o mesmo `nmap -sS -Pn -p-` gerou a detecção completa (`100519` e `100520`) com **`0` alertas `202` e `0` alertas `203`** após a janela de 90 s.

### Correlação de campos JSON dinâmicos no Wazuh (`src_ip` vs `srcip`)
- **Causa:** eventos do Suricata `eve.json` são decodificados pelo decoder `json`, produzindo campos dinâmicos `src_ip`, `dest_ip` e `dest_port` (diferentes dos campos estáticos `srcip`/`dstip`/`dstport` do decoder `windows-firewall`).
- **Solução:** utilizar `<same_field>src_ip</same_field>`, `<same_field>dest_ip</same_field>` e `<different_field>dest_port</different_field>` na regra heurística `100520`, validando antes com 3 eventos reais no `/var/ossec/bin/wazuh-logtest`.

---

## 5. Telemetria de autenticação e regras customizadas (Cenário `T1110`)

### `Connection reset by peer` na `WEB01` e silêncio no SIEM para `PerSourcePenalties` (OpenSSH `9.8+`)
- **Sintoma:** uma segunda rajada SSH contra a `WEB01` (`10.10.10.20:22`) falhou imediatamente com `Connection reset by peer`, sem gerar alerta correspondente no Wazuh.
- **Diagnóstico com evidência:** `journalctl -u ssh` mostrou o mecanismo nativo `PerSourcePenalties` do OpenSSH `9.8+` (Ubuntu `26.04.1 LTS`) ativando penalidade de `16 s` (`srclimit_penalise: 10.10.10.66/32: activating ipv4 penalty of 16 seconds for penalty: failed authentication`) e descartando a conexão seguinte (`drop connection #0`). No `wazuh-logtest`, ambas as linhas caíram na regra genérica `1002` (nível `2`, abaixo do limiar de alerta `3`).
- **Solução:** criação da regra customizada `100530` (nível `8`, `T1110`/`T1110.001`) filha da `5700`, validada no `wazuh-logtest`.

### `WIN11-CLI01` sem receber tráfego RDP após religar as VMs
- **Sintoma:** a primeira tentativa da Rodada 3 contra `10.10.10.100:3389` gerou `0` eventos `4625` na `WIN11-CLI01` e `0` alertas no `SIEM01`.
- **Causa:** a estação `WIN11-CLI01` (que usa DHCP) foi ligada antes do `DC01` (servidor DHCP da `VMnet2`), obtendo endereço diferente de `10.10.10.100`.
- **Solução:** sempre inicializar o `DC01` primeiro (ou renovar o lease DHCP com `ipconfig /renew` após o `DC01` subir) e confirmar o IP atual com `Get-NetIPAddress`.

### Falhas RDP no Windows 11 com `LogonType 3` e sem Event ID `140` no `RdpCoreTS`
- **Sintoma:** todas as 32 falhas `4625` na Rodada 3 (RDP) registraram `LogonType 3` (Network) em vez de `LogonType 10`, e não houve Event ID `140` em `RdpCoreTS/Operational` (além de o canal não estar configurado no `ossec.conf` do agente).
- **Causa:** com NLA (*Network Level Authentication* / CredSSP) habilitado por padrão no Windows 11, a falha de credenciais ocorre antes da criação da sessão gráfica RDP.
- **Solução investigativa:** correlacionar o timestamp dos eventos `4625` na `WIN11-CLI01` com os alertas `ET INFO RDP - Response To External Host` (`86601`) do Suricata na `WEB01` (~450–536 ms de antecedência), confirmando o vetor RDP.

### Alertas `92213` (nível `15`) e `92217` (nível `6`) no `DC01` durante investigação
- **Sintoma:** durante a Rodada 2 no `DC01`, o Dashboard exibiu alerta de severidade `15` (`92213 — Executable file dropped in folder commonly used by malware`) e alertas de severidade `6` (`92217`).
- **Diagnóstico com evidência:** consulta aos campos Sysmon Event ID `11` (`image` e `targetFilename`) no `ossec-alerts-02.json` comprovou que eram processos nativos do Windows: `powershell.exe` criando `__PSScriptPolicyTest_*.ps1` em `Temp` (checagem automática de AppLocker/WDAC ao abrir o PowerShell), `cleanmgr.exe` (`SilentCleanup`) extraindo DLLs do DISM e `MpCmdRun.exe` (Windows Defender) gravando `mpam-*.exe`.
- **Solução:** classificados como falsos positivos legítimos e adicionados à fila de tuning da Fase 4.

### `alerts.json` vazio ao consultar eventos do dia anterior (`ossec-alerts-DD.json` sem `.gz`)
- **Sintoma:** ao rodar `zgrep` no arquivo `.json.gz` do dia anterior, o arquivo não existia, mesmo tendo havido rotação à meia-noite.
- **Causa:** quando a VM `SIEM01` é desligada antes da rotina de compressão, o arquivo rotacionado em `/var/ossec/logs/alerts/AAAA/Mês/` fica salvo como `ossec-alerts-DD.json` (sem `.gz`).
- **Solução:** listar o diretório com `ls -la /var/ossec/logs/alerts/AAAA/Mês/` e usar `grep` (para `.json`) ou `zgrep` (para `.json.gz`).

---

## 6. Telemetria Kerberos e ponto cego no ruleset nativo (Cenário `T1558.003`)

### Event ID `4769` remoto desaparecia completamente do Wazuh Dashboard e `alerts.json`
- **Sintoma:** durante a Rodada 1 de Kerberoasting, o `DC01` registrou múltiplos eventos `4769` (`Service = svc.backup`, `EncType = 0x17`, `SourceIP = ::ffff:10.10.10.66`), mas nenhum deles apareceu no Dashboard nem no `alerts.json` — apenas os 29 eventos `4769` locais (`ipAddress = ::1`) apareciam sob a regra `60106`.
- **Diagnóstico com evidência:** a inspeção das filhas da `60106` (`grep -rn "<if_sid>60106</if_sid>" /var/ossec/ruleset/rules/`) revelou que a regra nativa **`92651`** (`0840-win_event_channel.xml`, `level="0"`) captura qualquer evento filho de `60106` cujo `win.eventdata.ipAddress` contenha padrão IPv4 diferente de `127.0.0.1`, **sem restringir `win.system.eventID` para `^4624$`**. Como nenhuma filha da `92651` (`92652` NTLM, `92653` RDP, `99920` IP malicioso) casa com `4769`, o evento morre silenciosamente em `level="0"`.
- **Solução:** fazer a regra customizada de **análise heurística** `100540` herdar explicitamente de **`<if_sid>60106, 92651</if_sid>`** (em `t1558_kerberoasting_rules.xml`), garantindo captura tanto para pedidos remotos quanto locais (`::1`), validada ao vivo com latência de `860 ms`.

### Suricata (`WEB01`) registrou `ldap` e `KRB_TGS_REP`, mas sem gerar `event_type: "alert"`
- **Sintoma:** na Rodada 2, nenhuma assinatura IDS disparou no Wazuh para o Kerberoasting vindo de `10.10.10.66`.
- **Diagnóstico com evidência:** a consulta filtrada ao `/var/log/suricata/eve.json` na janela exata (`11:21`, excluindo `dns`) confirmou que o Suricata registrou os eventos de protocolo `event_type: "ldap"` (`:389`) e `event_type: "krb5"` (`:88`, `KRB_TGS_REP`) para todas as 4 execuções, mas `0` eventos `event_type: "alert"` no ruleset ET Open.
- **Lição:** ausência de alerta no IDS não significa ausência de atividade na rede; a detecção primária de `T1558.003` deve apoiar-se no Event ID `4769` do controlador de domínio, usando a telemetria de protocolo do Suricata como confirmação *cross-source*.

---

## 7. Pass-the-Hash, GPO de auditoria e movimentação lateral (Cenário `T1550.002` / `T1021.002`)

### Habilitar `Audit File Share` na GPO zerou `Audit Logon` (`4624 = 0`) na Rodada 2
- **Sintoma:** após habilitar `Audit File Share` em *Advanced Audit Policy Configuration* na `GPO-SOC-Auditoria-Avancada` e rodar `gpupdate /force`, os eventos `5140` passaram a chegar normalmente, mas **todos os Event IDs `4624` desapareceram** (tanto no `alerts.json` quanto localmente na `WIN11-CLI01`), e o módulo SCA CIS Benchmark do Wazuh no `DC01` emitiu `19011` (*Ensure 'Audit Logon' is set to 'Success and Failure': Status changed from passed to failed*).
- **Causa:** conflito clássico do Windows entre *Legacy Audit Policy* e *Advanced Audit Policy*. Quando uma GPO passa a gravar qualquer subcategoria em *Advanced Audit Policy* (`audit.csv`), o Windows sobrescreve as categorias legadas — zerando subcategorias que não estavam configuradas explicitamente na seção avançada.
- **Solução:** configurar explicitamente **`Logon/Logoff → Audit Logon` (Success and Failure)** (e conferir `Audit Kerberos Service Ticket Operations`) dentro de *Advanced Audit Policy Configuration* na `GPO-SOC-Auditoria-Avancada`, aplicar `gpupdate /force` e validar ambos via `auditpol` usando GUIDs universais (`{0CCE9215-...}` e `{0CCE9224-...}`).

### Regex `(?i)(ADMIN|C)\$$` na regra `100551` disparou indevidamente para `\\*\IPC$`
- **Sintoma:** na Rodada 2, a regra heurística `100551` (projetada para `ADMIN$` e `C$`) disparou também `3`× para `\\*\IPC$`.
- **Causa:** a string `IPC$` termina literalmente em `C$` (`IP` + `C$`), casando o padrão sem âncora de separador.
- **Solução:** ancorar a barra invertida antes do nome do share (**`(?i)\\(ADMIN|C)\$$`**) e herdar de `<if_sid>60103, 67017</if_sid>` (cobrindo a regra nativa `67017` em `0955-WEF-baseline_rules.xml`). Na Rodada 2b, `100551` gerou `10`× `C$`, `5`× `ADMIN$` e **`0`× `IPC$`**.

### Regra de firewall SMB (`FPS-SMB-In-TCP-NoScope`) vinha desabilitada no perfil `Domain` da `WIN11-CLI01`
- **Sintoma / Pré-voo:** `Get-NetFirewallRule -Name "FPS-SMB-In-TCP*"` mostrou todas as 3 regras (`FPS-SMB-In-TCP-V2`, `FPS-SMB-In-TCP` e `FPS-SMB-In-TCP-NoScope`) com `Enabled: False`.
- **Solução:** habilitar exclusivamente `FPS-SMB-In-TCP-NoScope` (perfil `Domain`) para simular estação administrada via SMB no domínio sem expor perfis `Private`/`Public`.

### `elevatedToken = %%1842` apareceu em logons NTLM tanto administrativos quanto comuns
- **Observação com evidência:** no Event ID `4624` (`LogonType 3`, `NtLmSsp`), `elevatedToken` retornou `%%1842` (*Yes*) tanto na `WIN11-CLI01` (`bruno.costa` Admin local) quanto no `DC01` (`bruno.costa` usuário comum), pois `%%1842` indica apenas ausência de *split token* UAC.
- **Lição:** nunca assumir semântica de campo do Windows sem checar contra o evento real; o privilégio administrativo efetivo foi confirmado via `Event ID 4672` (`67028`) e sucesso/falha em `Event ID 5140`.

---

## 8. Tarefas agendadas, coleta XPath e ruleset nativo (Cenário `T1053.005`)

### Persistência local via `schtasks.exe` e `Register-ScheduledTask` gerou `0` alertas no baseline
- **Sintoma:** na Rodada 1, tanto `schtasks /create` (`SOCLab-Task-CLI`) quanto PowerShell `Register-ScheduledTask` (`SOCLab-Task-PS`) foram executados com sucesso na `WIN11-CLI01` sem gerar **nenhum** alerta no `alerts.json`, embora o Windows registrasse `106` em `TaskScheduler/Operational` e `Event ID 1` no Sysmon.
- **Causas comprovadas:** *(i)* `Other Object Access Events` (`{0CCE9227-69AE-11D9-BED3-505054503030}`) estava em `Sem Auditoria` (impedindo `4698`/`4699`/`4702`); *(ii)* `Microsoft-Windows-TaskScheduler/Operational` (`15.786` eventos) não constava no `ossec.conf`; e *(iii)* o ruleset padrão do Wazuh `4.14.10` não possui regra promovendo `schtasks.exe` no Sysmon nem `4699`/`4702` no log *Security*.
- **Solução:** habilitar `Audit Other Object Access Events` (Success and Failure) na seção *Advanced Audit Policy* da `GPO-SOC-Auditoria-Avancada`, adicionar coleta filtrada por XPath (`EventID=106 or EventID=140 or EventID=141 or EventID=142`) em `ossec.conf` e criar as regras de análise heurística `100560`–`100564` (`t1053_scheduled_task_rules.xml`).

### Regras nativas `67014` (`106`) e `67015` (`141`) exibiam descrição vazia `"Task Scheduler: ."`
- **Sintoma:** após habilitar a coleta do canal `Microsoft-Windows-TaskScheduler/Operational`, os alertas nativos `67014` e `67015` (nível `3`, em `0955-WEF-baseline_rules.xml`) chegaram ao SIEM com a descrição literal `"Task Scheduler: ."`.
- **Diagnóstico com evidência:** a inspeção do JSON em `alerts.json` mostrou que o campo `win.eventdata.message` (referenciado pela regra nativa) não existe nesses eventos — o texto fica em `win.system.message`, enquanto os campos estruturados são `taskName` + `userContext` no Event ID `106` e `taskName` + `userName` no Event ID `141`.
- **Solução:** ancorar as regras de alta severidade (`100560`, `100561`, `100563`, `100564`) nos eventos `4698`/`4699` (com `taskContent` XML completo e descrições enriquecidas), mantendo `TaskScheduler/Operational` filtrado via XPath como telemetria complementar de defesa em profundidade.

### `rpcCallClientLocality` retornou `"0"` mesmo na criação remota de tarefa via `impacket-atexec`
- **Sintoma / Achado empírico:** ao inspecionar o JSON real do `Event ID 4698` e `4699` gerado pelo `impacket-atexec` vindo do `KALI01` (`10.10.10.66`, tarefa `\AEjONKVI`), o campo `win.eventdata.rpcCallClientLocality` veio `"0"` — idêntico às criações locais via `schtasks.exe` e PowerShell.
- **Causa:** o `atexec` comunica-se via named pipe SMB `\pipe\atsvc`, fazendo a chamada RPC ser despachada localmente pelo serviço no endpoint alvo.
- **Solução:** não filtrar execução remota por `rpcCallClientLocality != 0`; utilizar a correlação comportamental `100564` (criação `4698` + exclusão `4699` da mesma `taskName` em `< 60 s`), que disparou nível `12` com precisão (`28,7 ms` entre criação e exclusão) e `0` falsos positivos nas exclusões pós-`60 s`.

### `tail -n 80 /var/ossec/logs/alerts/alerts.json` ocultou eventos de teste logo após reiniciar o agente Windows
- **Sintoma:** imediatamente após reiniciar o `WazuhSvc` na `WIN11-CLI01` e executar o micro-teste `SOCLab-Calib` (`14:38:18`), um `tail -n 80` no `alerts.json` não exibiu os alertas `60228`/`67014`/`67015`.
- **Causa:** com `<scan_on_start>yes</scan_on_start>` no módulo SCA do agente, o reinício disparou uma rajada imediata de mais de 80 eventos `67027` (`4688`) e `92205`/`92066` nos segundos seguintes, empurrando os alertas das `14:38:18` para além das últimas 80 linhas.
- **Solução:** sempre filtrar `alerts.json` por janela de timestamp (`grep -E "AAAA-MM-DDTHH:MM"`) em vez de depender de `tail -n` fixo após reinicializações de agente.

---

## 9. Exfiltração HTTP/DNS, herança Sysmon `92101` e formato DNS v3 do Suricata `8.0.3` (Cenário `T1048`)

### Regra nativa `92101` (`level="0"`) silenciava `powershell.exe` no Sysmon Event ID `3`
- **Sintoma:** na Rodada 1, o Sysmon registrou localmente `powershell.exe → 10.10.10.66:8080` (`Event ID 3`), mas o evento gerou **`0` alertas** no `SIEM01`.
- **Causa:** em `0810-sysmon_id_3.xml`, a regra nativa `92101` captura qualquer evento `sysmon_event3` de `powershell.exe` sobre TCP com **`level="0"`** e só possui filhas para as portas `135` (`92102`), `389` (`92103`) e `5985` (`92110`). Uma regra customizada herdando apenas de `61605` não receberia eventos de `powershell.exe`.
- **Solução:** na regra heurística `100572` (`t1048_exfiltration_rules.xml`), herdar explicitamente de **`<if_sid>61605, 92101</if_sid>`** (mesma técnica aplicada no Cenário 03 com `60106, 92651`), garantindo disparo nível `8` ao vivo na Rodada 2 (`1.963 ms`).

### `curl.exe` encerrando rápido gerou `Image: <unknown process>` no Sysmon Event ID `3`
- **Sintoma / Achado empírico:** durante os uploads HTTP `POST` (`35.098` bytes) via `curl.exe`, o Sysmon Event ID `3` gravou `RuleName: Proxy | Protocol: tcp | DestinationIp: 10.10.10.66 | DestinationPort: 8080`, porém com `Image: <unknown process>`, impedindo o disparo da regra de endpoint `100572` para esse executável.
- **Causa:** processos ultracurtos que abrem o socket, transmitem poucos kilobytes e encerram em milissegundos podem finalizar antes de o driver do Sysmon resolver o caminho completo do processo na fila assíncrona do evento de rede.
- **Lição:** defesa em profundidade é indispensável — a camada de rede (`WEB01` Suricata `8.0.3`, regras `100570` nível `8` e `100571` nível `10`) detectou o upload do `curl.exe` em **`592–599 ms`** mesmo com a limitação do endpoint.

### Campo `http.length` no Suricata `eve.json` refletiu o tamanho da resposta (`3` bytes), não do upload
- **Sintoma:** ao inspecionar o JSON real do `eve.json` na `WEB01` durante um `POST` de `35.098` bytes, o campo `http.length` registrou `"length": 3` (correspondente à resposta `"OK\n"` devolvida pelo servidor Python).
- **Solução:** não usar `http.length` para detectar volume de upload HTTP no Suricata; combinar método (`POST`/`PUT`), destino em IP literal (`http.hostname`) e *User-Agent* CLI/script (`100570`) com a promoção das assinaturas ET Open (`100571`).

### Suricata `8.0.3` grava consultas DNS em `version: 3` (`dns.queries[0].rrname`), deixando `.dns.rrname` vazio
- **Sintoma:** a consulta inicial no `eve.json` usando `jq` em `.dns.rrname` exibiu `-` para todos os eventos `event_type: "dns"`.
- **Diagnóstico com evidência:** a inspeção do objeto `.dns` bruto mostrou `"version": 3` com o nome consultado dentro do array **`dns.queries[0].rrname`** (ex.: `01-534f434c...exfil.kali.lab`), enquanto o `jq` atualizado exibiu todos os `6` pares `request`/`response` (`NXDOMAIN`) corretamente.

---

## 10. Tuning e análise de alertas históricos (Fase 4)

### `jq` abortou a leitura de todo o histórico de alertas na linha `1828`
- **Sintoma:** ao rodar `jq` sobre `/var/ossec/logs/alerts/2026/*/*.json`, o comando retornou `jq: parse error: Invalid literal at line 1828, column 1947` e parou de processar os arquivos seguintes, ocultando mais de 90% dos alertas históricos (incluindo Suricata e cenários de dezembro).
- **Causa:** 2 linhas truncadas/corrompidas em `2026/Dec/ossec-alerts-01.json` (`1` linha) e `2026/Nov/ossec-alerts-18.json` (`1` linha), típicas de reinicializações durante gravação em disco.
- **Solução:** usar um script Python lendo linha por linha com `try: json.loads(line)` para pular linhas corrompidas contabilizando-as explicitamente — revelando todos os **`33.565` alertas válidos**.

### `1.140` alertas nível `7` da regra `510` (`rootcheck`: *Trojaned version of file '/bin/ls'*) no Ubuntu `26.04`
- **Sintoma:** tanto o `SIEM01` (`42 × 20`) quanto a `WEB01` (`15 × 20`) disparavam continuamente a regra nativa `510` acusando versão trojanizada de `ls`, `cat`, `echo`, `env`, `chmod`, `chown`, `chgrp`, `date`, `md5sum` e `uname` em `/bin/` e `/usr/bin/`.
- **Diagnóstico com evidência:** `ls -la` e `readlink -f` confirmaram que todos os `10` binários são symlinks legítimos para **`/usr/lib/cargo/bin/coreutils/*`** (`uutils-coreutils`, reescrita em Rust adotada pelo Ubuntu `26.04`), cujas strings internas casam com assinaturas antigas de `rootkit_trojans.txt` do Wazuh `4.14.10`.
- **Solução:** criação da regra cirúrgica `100587` (`level="0"`, `<if_sid>510</if_sid>`) restrita exatamente a esses `10` binários em `/(usr/)?bin/`, mantendo o `rootcheck` ativo para qualquer outro executável ou anomalia real.

### `80,6%` dos disparos da regra customizada `100510` eram falsos positivos `UDP` do próprio `DC01`
- **Sintoma:** o levantamento histórico mostrou `29` de `36` alertas `100510` (nível `10`) acusando o `DC01` (`10.10.10.10`) como origem de varredura de portas na `WIN11-CLI01`.
- **Causa:** a `100510` correlacionava qualquer `4101` (`DROP`), somando pacotes `UDP` de broadcast NetBIOS (`10.10.10.255:137/138`) e portas efêmeras `UDP` descartadas pelo firewall.
- **Solução:** introdução da regra intermediária `100509` (`level="5"`, `<options>no_log</options>`, `<protocol>TCP</protocol>`) alimentando a `100510` (agora com `ignore="60"`), zerando os `29` FPs `UDP` e segurando duplicatas em scans `TCP` reais. Note que regras intermediárias usadas em `<if_matched_sid>` precisam manter `level > 0` com `no_log` (regras `level="0"` não entram no contador de frequência do `analysisd`).

### Variações reais de caminhos Windows descobertas na inspeção dos logs (`ADMINI~1`, falta de barra e `/`)
- **Observações empíricas no `SIEM01`:**
  1. `cleanmgr.exe` (`92213`) grava caminhos com nome curto 8.3 (`C:\Users\ADMINI~1\AppData\Local\Temp\<GUID>\*.dll`).
  2. `MpCmdRun.exe` (`92217`) no Windows 11 cria subpastas sem separador entre o GUID e `MpCommU` (`C:\Windows\SystemTemp\<GUID>MpCommU\mpam-*.exe`).
  3. O módulo SCA (`92066`) no `DC01` passou `C:\Windows\TEMP/secexport.inf` (barra normal `/`) em `38` de `528` execuções.
- **Lição:** sempre validar as regex PCRE2 contra os eventos reais armazenados antes de considerar um tuning fechado — foi essa checagem quantitativa que pegou os `38` eventos de `TEMP/secexport` (`490 → 528` = `100%`).

---

## 11. Automação, Active Response e Grafana OSS (Fase 5)

### `grep -c "ERROR:"` em `/var/ossec/logs/ossec.log` retornou falso aviso (`binary file matches`)
- **Sintoma:** o `lab-healthcheck.sh` acusou `1 linha(s) ERROR` nas últimas 100 linhas do `ossec.log`, mas o `grep` manual retornou `binary file matches` e erros históricos antigos de `2026/12/01`.
- **Causa:** presença de caractere nulo em registro antigo fez o GNU `grep` classificar o arquivo como binário e contar `1` correspondência mesmo sem erro recente.
- **Solução:** alterar a checagem no `scripts/lab-healthcheck.sh` para `grep -ac "ERROR:"` (`-a` força tratamento como texto).

### `scp` retornou `Permission denied` ao criar novo arquivo em `/home/socadmin/cyberlab/scripts/`
- **Sintoma:** ao atualizar `scripts/` do host Windows para o `SIEM01`, arquivos existentes foram sobrescritos, mas a criação de `smoke-test-lab.sh` falhou com `dest open ...: Permission denied`.
- **Causa:** a pasta `scripts/` no `SIEM01` ficou com permissão/dono restritivo após manipulação anterior como `root`.
- **Solução:** restaurar posse e permissões no `SIEM01` com `chown -R socadmin:socadmin /home/socadmin/cyberlab` e `chmod -R u+rwX /home/socadmin/cyberlab`, e utilizar caminhos absolutos (`/home/socadmin/...`) no `scp` SFTP moderno do `KALI01` para evitar problemas de expansão de `~/`.

### Smoke test na 1ª execução disparou apenas `2× 100519` (sem acionar `100520`)
- **Sintoma:** testar as portas `3306`, `5801`, `1433` e `5900` com `nc -z` gerou apenas `2` alertas `100519` (`3306` e `1433`), ficando abaixo do limiar `frequency="3"` da `100520`.
- **Causa:** a assinatura Suricata ET Open `sid:2002910` (*Potential VNC Scan 5800-5820*) possui *threshold* interno de múltiplos pacotes antes de gerar alerta.
- **Solução:** trocar a lista no `scripts/smoke-test-lab.sh` para `3306, 1433, 1521, 5432` (MySQL, MSSQL, Oracle e PostgreSQL — disparo no 1º `SYN`), validando `100519`, `100520` (nível `10`), `100571` (nível `10`) e `100570` (nível `8`) em `4 segundos`.

### `grafana-cli plugins install` falhou no Grafana `13.4.0`
- **Sintoma:** `grafana-cli plugins install grafana-opensearch-datasource` exibiu aviso de descontinuação e falhou com `Grafana-server Init Failed: Could not find config defaults, make sure homepath command line parameter is set`.
- **Solução:** utilizar o novo subcomando com `--homepath` explícito:
  ```bash
  sudo grafana cli --homepath /usr/share/grafana plugins install grafana-opensearch-datasource
  sudo systemctl restart grafana-server
  ```

### Particularidades do Grafana `13.4.0` + `grafana-opensearch-datasource v2.34.9` sobre o Wazuh Indexer
- **Compatibilidade de versão (`7.10.2`):** o Wazuh Indexer (`OpenSearch 2.19.6`) responde `version.number: "7.10.2"` em `GET /` por compatibilidade legada; no datasource OpenSearch do Grafana, utilizar o botão **Get Version and Save** (que configura *OpenSearch compatibility mode*) e conferir Basic Auth + *Skip TLS Verify*.
- **Painéis `terms` exibindo apenas 1 valor (`Count`):** consultas `terms` sem `date_histogram` retornam dados em formato tabular; nos painéis `piechart` e `bargauge` do Grafana, é necessário definir `reduceOptions.values = true` (com `false`, o Grafana reduz a coluna inteira para a última linha).
- **`Bar charts require a string or time field` em `rule.level`:** como `rule.level` é `long` no OpenSearch, o painel `barchart` exige a transformação nativa `convertFieldType` convertendo `rule.level` para `string`.

