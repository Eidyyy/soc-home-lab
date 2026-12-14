# Fase 4: Tuning de regras customizadas e redução de falsos positivos

Concluída a Fase 3 com 6 cenários de ataque validados ao vivo e 22 regras customizadas de **análise heurística**, a Fase 4 aplicou engenharia de detecção sobre o histórico completo de alertas do `SIEM01` (`novembro` e `dezembro` de `2026`) para reduzir a fadiga de alertas de forma cirúrgica — **sem desabilitar nenhuma regra pai** e **comprovando ausência de regressão** tanto no `wazuh-logtest` quanto em ataques controlados ao vivo.

> **Resumo do impacto medido sobre o histórico real (`33.628` alertas):**
> - **Alertas de nível >= 6 (foco de triagem em SOC):** redução de `5.484 → 2.987` (**`-2.497` alertas, `-45,5%`**).
> - **Alertas totais (todos os níveis):** redução de `33.628 → 30.518` (**`-3.110` alertas, `-9,2%`**; chegando a **`-3.148`** após o ajuste fino `[/\\]+` da `100585` para cobrir os `38` eventos restantes de `secexport.inf`).
> - **Regressão ao vivo:** `0` perdas de detecção (`100519`/`100520` no `nmap` do `KALI01` e `92213` nível `15` no script `.ps1` de teste no `DC01` continuaram disparando normalmente).

---

## 1. Princípio de engenharia de detecção aplicado

Em operações reais de SOC, desabilitar uma regra inteira porque ela gerou ruído cria **pontos cegos críticos** (*falsos negativos*). Toda intervenção nesta fase seguiu três regras:

1. **Investigação baseada em evidência nos logs brutos:** antes de escrever qualquer exceção, cada regra candidata foi inspecionada nos campos reais (`win.eventdata.image`, `targetFilename`, `parentImage`, `commandLine`, `protocol`, `src_ip`, `dest_port`, `alert.signature_id`, `full_log`).
2. **Supressão cirúrgica via regras filhas `level="0"`:** nenhuma regra nativa (`510`, `61640`, `86601`, `92066`, `92201`, `92205`, `92213`, `92217`) ou customizada (`100510`, `100519`) foi desativada — apenas a combinação exata de campos comprovadamente benignos é rebaixada para `level="0"` no arquivo dedicado [`detections/wazuh/tuning_fp_rules.xml`](../detections/wazuh/tuning_fp_rules.xml).
3. **Validação dupla (offline + regressão ao vivo):** toda regra nova foi testada com amostras reais de falso positivo **e** de ataque real no `wazuh-logtest` e, em seguida, validada ao vivo com as VMs operando.

---

## 2. Levantamento do baseline completo no `SIEM01`

O levantamento inicial com `jq` abortou na linha `1828` de `ossec-alerts-01.json` por causa de uma linha JSON truncada (ver [`docs/troubleshooting.md`](troubleshooting.md#10-tuning-e-análise-de-alertas-históricos-fase-4)). Utilizando um parser Python linha a linha sobre os `13` arquivos diários de `/var/ossec/logs/alerts/2026/*/*.json` (`nov–dez/2026`), foram processados **`33.565` alertas válidos** (apenas `2` linhas corrompidas puladas em todo o histórico).

![Baseline completo dos alertas no SIEM01](../evidence/fase4/fase4-siem01-baseline-top-alertas.png)
*Evidência: Top 25 geral e Top 20 de nível >= 6 sobre todos os 33.565 alertas históricos do `SIEM01`, revelando que quase metade dos alertas de severidade média/alta/crítica provinha de poucos falsos positivos recorrentes.*

### Principais achados na inspeção dos campos reais

Além dos 6 casos previamente catalogados durante as Fases 2 e 3, o levantamento completo revelou **4 achados decisivos**:

1. **`100510` (nível `10`, nossa própria regra de `pfirewall.log`):** `29` de `36` alertas (**`80,6%`**) tinham como origem o próprio **`DC01` (`10.10.10.10`)** em tráfego **`UDP`** (`12`× broadcast NetBIOS `10.10.10.255` portas `137`/`138` + `17`× portas efêmeras UDP para `10.10.10.100`). Todos os **`7` alertas `TCP`** eram verdadeiros positivos dos scans `nmap` do `KALI01` (`10.10.10.66`).
2. **Ubuntu `26.04` `uutils-coreutils` (Rust) vs. Wazuh `rootcheck` (`510`, nível `7`):** `100%` dos **`1.140` alertas** da regra `510` (`42 × 20` no `siem01` + `15 × 20` na `WEB01`) correspondiam exatamente a `10` binários padrão (`/bin/` e `/usr/bin/`: `cat`, `chgrp`, `chmod`, `chown`, `date`, `echo`, `env`, `ls`, `md5sum`, `uname`), todos comprovados via `readlink -f` como symlinks para `/usr/lib/cargo/bin/coreutils/*` — pacote Rust que substituiu o GNU coreutils no Ubuntu `26.04` e dispara as assinaturas antigas de trojan do `rootcheck`.
3. **Módulo SCA do próprio agente Wazuh (`92066`, `92201`, `92205`, `92213`):** o agente Wazuh Windows (32-bit) aciona `SysWOW64\WindowsPowerShell\v1.0\powershell.exe` para coletar o CIS Benchmark via `SecEdit.exe /export /cfg C:\Windows\TEMP\secpol.cfg` (`528`× `92066`) e dispara automaticamente a checagem nativa de política AppLocker/WDAC do PowerShell criando `__PSScriptPolicyTest_<aleatório>.ps1` (`450`× `92201` + `248`× `92205` + `54`× `92213` = **`752` alertas de nível `9` e `15`**!).
4. **`svchost.exe → explorer.exe` (`61640`, nível `12`):** `100%` dos **`45` alertas críticos** correspondiam a operações nativas COM/DCOM do Windows (`C:\Windows\System32\svchost.exe` iniciando `C:\Windows\explorer.exe` com `/NoUACCheck` ou `/factory,{<GUID>} -Embedding`).

![Inspeção de campos reais Sysmon e pfirewall](../evidence/fase4/fase4-siem01-inspecao-fp-sysmon-pfirewall.png)
*Evidência: agrupamento real de `image`, `parentImage`, `targetFilename`, `commandLine`, `full_log` e `protocol` das regras `92213`, `92217`, `92201`, `92205`, `92066`, `61640`, `510` e `100510`.*

![Inspeção de campos reais Suricata e 92652](../evidence/fase4/fase4-siem01-inspecao-fp-suricata.png)
*Evidência: detalhamento de `86601` (`112`× `ET INFO Spotify P2P Client`), `100519` (`11`× SSH administrativo vindo de `10.10.10.1`) e `92652` (todos vindos de `10.10.10.66`, confirmados como verdadeiros positivos da Fase 3).*

![Comprovação uutils-coreutils no Ubuntu 26.04](../evidence/fase4/fase4-siem01-ubuntu2604-uutils-coreutils.png)
*Evidência: `ls -la` e `readlink -f` no `SIEM01` provando que `/usr/bin/ls`, `/usr/bin/env` e `/usr/bin/echo` apontam para `/usr/lib/cargo/bin/coreutils/*` (Rust `uutils-coreutils`).*

![Divisão TCP vs UDP na 100510 e detalhamento de 92217 e 510](../evidence/fase4/fase4-siem01-100510-tcp-vs-udp-e-510.png)
*Evidência: separação exata da `100510` (`29` FPs `UDP` do `DC01` vs. `7` TPs `TCP` do `KALI01`), detalhamento dos `261` alertas de `MpCmdRun.exe` na `92217` e lista de binários da regra `510`.*

---

## 3. Intervenções implementadas e o que foi mantido intocado

As alterações foram divididas em dois arquivos no manager (`/var/ossec/etc/rules/`):
- [`detections/wazuh/windows-firewall_rules.xml`](../detections/wazuh/windows-firewall_rules.xml): atualização da `100510` com a regra intermediária `100509` (`<protocol>TCP</protocol>` + `<options>no_log</options>`) e `ignore="60"`.
- [`detections/wazuh/tuning_fp_rules.xml`](../detections/wazuh/tuning_fp_rules.xml): 8 regras cirúrgicas de supressão (`100580`–`100587`, `level="0"`).

| Regra | Pai (`if_sid`) | Caso tratado | Critério cirúrgico aplicado | O que continua alertando |
|---|---|---|---|---|
| **`100509` + `100510`** | `4101` | `100510` em `UDP` do `DC01` + duplicatas no `WIN11-CLI01` | `100509` (`level="5"`, `no_log`) restringe a `<protocol>TCP</protocol>`; `100510` usa `if_matched_sid=100509` + `ignore="60"` | Qualquer varredura `TCP` de 3+ portas distintas em 120 s (1 alerta limpo por janela de 60 s) |
| **`100580`** (`level="0"`) | `86601` | `ET INFO Spotify P2P Client` | `signature_id=2027397`, `src_ip=10.10.10.1`, `dest_ip=10.10.10.255`, `dest_port=57621` | Todos os demais alertas Suricata e qualquer tráfego Spotify fora desse broadcast do host |
| **`100581`** (`level="0"`) | `100519` | `ET SCAN Potential SSH Scan` do host admin | `signature_id` `2001219` ou `2003068`, `src_ip=10.10.10.1`, `dest_port=22` | Scans SSH de qualquer outra origem (ex.: `KALI01` `10.10.10.66`), brute force (`100521`) e outras portas |
| **`100582`** (`level="0"`) | `92201, 92205, 92213` | `__PSScriptPolicyTest_*.ps1` (AppLocker/WDAC) | `powershell.exe` oficial (`System32`/`SysWOW64`) gravando exatamente `__PSScriptPolicyTest_<rand>.ps1` em `Temp`/`SystemTemp` | Qualquer outro `.ps1` gravado pelo PowerShell ou por outros processos em `Temp` |
| **`100583`** (`level="0"`) | `92213` | `cleanmgr.exe` (`SilentCleanup` / DISM) | `C:\Windows\System32\cleanmgr.exe` gravando `.dll` dentro de `AppData\Local\Temp\<GUID>\` (cobre `ADMINI~1` e nomes completos) | Qualquer `.exe`/`.ps1` ou gravação fora de subpasta GUID válida do DISM |
| **`100584`** (`level="0"`) | `92217` | `MpCmdRun.exe` (Windows Defender) | `C:\Program Files\Windows Defender\MpCmdRun.exe` gravando `mpam-<hex>.exe` ou `UpdatePlatform.exe` em `NetworkService\...\Temp` ou `SystemTemp\<GUID>MpCommU\` | Qualquer outro executável gravado na árvore `C:\Windows\` |
| **`100585`** (`level="0"`) | `92066` | Wazuh SCA exportando política (`SecEdit.exe`) | `SysWOW64\powershell.exe` → `SysWOW64\SecEdit.exe` com `/export /cfg C:\Windows\TEMP[/\](secpol.cfg\|secexport)` | Qualquer uso de `SecEdit.exe /configure` ou alteração de política de segurança |
| **`100586`** (`level="0"`) | `61640` | `svchost.exe → explorer.exe` (COM/DCOM) | `System32\svchost.exe` iniciando `C:\Windows\explorer.exe` com `/NoUACCheck` ou `/factory,{<GUID>} -Embedding` | `explorer.exe` iniciado por processos anômalos (`cmd`, `powershell`, `mshta`) ou sem os flags COM |
| **`100587`** (`level="0"`) | `510` | `rootcheck` em Ubuntu `26.04` (`uutils-coreutils`) | `Trojaned version of file '/(usr/)?bin/(cat\|chgrp\|chmod\|chown\|date\|echo\|env\|ls\|md5sum\|uname)' detected.` | Qualquer outro binário acusado pelo `rootcheck` (ex.: `sshd`, `ps`, `netstat`), portas ou arquivos ocultos |

### Decisões explícitas de NÃO supressão (segurança em primeiro lugar)
- **`92652` (`33` alertas nível `6`):** embora aparecesse no Top 20, a inspeção comprovou que **100% vieram de `10.10.10.66` (`KALI01`)** nos cenários da Fase 3 — são verdadeiros positivos e permaneceram intactos.
- **`92217` para `cmd.exe` (`11` alertas) e processos em `SystemTemp\<GUID>MpCommU\UpdatePlatform.exe` (`62` alertas):** não foram suprimidos porque criar exceção para `cmd.exe` ou para executáveis disparados a partir de diretórios temporários (`SystemTemp`) abriria margem para abuso por atacantes (*bypass* de detecção).

---

## 4. Instalação, validação offline (`wazuh-logtest`) e medição Antes vs. Depois

Após instalar os dois arquivos no `SIEM01`, a árvore completa de regras passou limpa no `/var/ossec/bin/wazuh-analysisd -t` e o serviço `wazuh-manager` subiu às `11:44:13 -03` (com o ajuste `[/\\]+` na `100585` aplicado às `11:54:33 -03`).

![Validação de sintaxe e reinício do wazuh-manager](../evidence/fase4/fase4-siem01-instalacao-analysisd-ok.png)
*Evidência: `wazuh-analysisd -t` sem erros de sintaxe/PCRE2 e `wazuh-manager.service` ativo (`active (running)`).*

### Validação no `wazuh-logtest`
O teste controlado no motor real do Wazuh comprovou quatro comportamentos simultâneos:
1. **3 linhas `DROP UDP` (`10.10.10.10 → 10.10.10.255`, portas `138`, `137`, `52393`):** permaneceram na `4101`, com **`0` disparos** de `100509` ou `100510`.
2. **6 linhas `DROP TCP` (`10.10.10.66 → 10.10.10.100`, portas `22`, `80`, `443`, `445`, `3389`, `8080`):** a 3ª porta (`443`) disparou **`100510` (nível `10`, `T1046`)** com `**Alert to be generated.`; na 6ª porta (`8080`), a regra casou em memória (`firedtimes: 2`), mas **sem `**Alert to be generated.`** — comprovando o `ignore="60"` segurando a duplicata!
3. **FPs do Suricata:** `ET INFO Spotify P2P Client` (`10.10.10.1 → .255:57621`) caiu na **`100580` (`level: 0`)** e `ET SCAN Potential SSH Scan` do host (`10.10.10.1 → .66:22`) caiu na **`100581` (`level: 0`)**.
4. **Regressão Suricata:** o mesmo `ET SCAN Potential SSH Scan` vindo do `KALI01` (`10.10.10.66 → 10.10.10.20:22`) continuou disparando **`100519` (`level: 5`, `T1046`)**.

![Validação da 100510 TCP no wazuh-logtest](../evidence/fase4/fase4-siem01-logtest-100510-tcp.png)
*Evidência: `wazuh-logtest` mostrando a 3ª porta `DROP TCP` (`443`) disparando `100510` nível `10` (`T1046`), enquanto a 4ª porta (`445`) permanece na intermediária `100509`.*

![Validação da 100581 vs regressão 100519 no wazuh-logtest](../evidence/fase4/fase4-siem01-logtest-100581-vs-100519.png)
*Evidência: `100581` (`level: 0`) suprimindo o SSH administrativo do host `10.10.10.1`, seguido pelo mesmo evento vindo do `KALI01` (`10.10.10.66`) disparando normalmente `100519` nível `5` (`T1046`).*

### Medição quantitativa: Antes vs. Depois no histórico completo

| Regra de tuning | Regra pai / alvo | Alertas suprimidos | Cobertura do FP |
|---|---|---:|---|
| `100509` / `100510` | `100510` (nível `10`, `UDP` do `DC01`) | `29` | `100%` dos FPs `UDP` (`29/29`) |
| `100580` | `86601` (nível `3`, Spotify P2P) | `112` | `100%` (`112/112`) |
| `100581` | `100519` (nível `5`, SSH host `10.10.10.1`) | `11` | `100%` (`11/11`) |
| `100582` | `92201` (lvl `9`), `92205` (lvl `9`), `92213` (lvl `15`) | `752` (`450 + 248 + 54`) | `100%` de `__PSScriptPolicyTest_*.ps1` |
| `100583` | `92213` (nível `15`, `cleanmgr.exe`) | `270` | DLLs DISM em pasta GUID |
| `100584` | `92217` (nível `6`, `MpCmdRun.exe`) | `261` | `100%` de `MpCmdRun.exe` (`261/261`) |
| `100585` | `92066` (nível `4`, Wazuh SCA `SecEdit.exe`) | `490` *(+`38` após ajuste `[/\\]+` = `528`)* | `100%` (`528/528`) |
| `100586` | `61640` (nível `12`, `svchost → explorer`) | `45` | `100%` (`45/45`) |
| `100587` | `510` (nível `7`, Ubuntu `26.04` `uutils`) | `1.140` | `100%` (`1.140/1.140`) |
| **Total (nível >= 6)** | **Alertas médios/altos/críticos** | **`-2.497`** (`5.484 → 2.987`) | **`-45,5%` de redução** |
| **Total geral** | **Todos os alertas do histórico** | **`-3.110`** *(ou `-3.148` pós-ajuste `100585`)* | **`-9,2%` (`-9,4%` pós-ajuste)** |

![Tabela de redução Antes vs Depois sobre os alertas históricos](../evidence/fase4/fase4-siem01-reducao-antes-depois.png)
*Evidência: simulação exata das regex PCRE2 sobre todos os alertas históricos do `SIEM01`, comprovando redução de `-45,5%` nos alertas de nível >= 6.*

---

## 5. Testes de regressão e operação ao vivo pós-tuning

Entre `11:44:13` e `12:08:30` (`24` minutos contínuos com todas as 5 VMs ligadas, módulo SCA ativo, Spotify aberto no host e conexões SSH administrativas ativas), foram executados dois testes de regressão controlados:

### 5.1 Regressão de rede (`KALI01` → `WEB01` e `WIN11-CLI01`)
Às `11:57:30 -03`, o `KALI01` (`10.10.10.66`) executou `nmap -sS -Pn -T4` em `15` portas contra `10.10.10.20` (`WEB01`) e `10.10.10.100` (`WIN11-CLI01`), concluído em `6,21 s`.

![Teste de regressão Nmap no KALI01](../evidence/fase4/fase4-kali01-regressao-nmap.png)
*Evidência: execução controlada do `nmap` no `KALI01` (`11:57:30 -03`) para validar preservação das regras `100519` e `100520`.*

O Wazuh recebeu **`5` × `100519`** (nível `5`) e **`1` × `100520`** (nível `10`, `T1046`) às `11:57:40–11:57:42`, enquanto o tráfego de Spotify (`86601`) e SSH administrativo do host (`10.10.10.1`) manteve **`0` falsos positivos**.

![Dashboard mostrando regressão Suricata 100519 e 100520](../evidence/fase4/fase4-siem01-dashboard-regressao-suricata.png)
*Evidência: Wazuh Dashboard (`Threat Hunting`) exibindo `5× 100519` e `1× 100520` nível `10` na `WEB01` logo após o scan do `KALI01`, sem ruído de Spotify nem SSH do host.*

### 5.2 Regressão de endpoint (`DC01` PowerShell — FP controlado vs. script de teste)
Às `12:05:09 -03`, o PowerShell no `DC01` criou simultaneamente dois arquivos em `$env:TEMP`:
1. `__PSScriptPolicyTest_fase4fp.ps1` (padrão benigno de AppLocker/WDAC) → **suprimido (`0` alertas)** pela `100582`.
2. `soclab-regressao-fase4.ps1` (script comum fora da exceção) → **disparou `1` × `92213` (nível `15`)** às `12:05:11.008` (~2 s de latência).

![Teste controlado de FP vs regressão no PowerShell do DC01](../evidence/fase4/fase4-dc01-regressao-powershell-ps1.png)
*Evidência: criação simultânea dos dois `.ps1` em `$env:TEMP` no `DC01` (`12:05:09 PM`) seguida de limpeza imediata.*

Na mesma janela (`12:05:19.334`), o módulo **SCA (`CIS Microsoft Windows Server 2022 Benchmark`, regra `19009`)** executou automaticamente no `DC01` com **`0` vazamentos** das regras `92066`, `92201`, `92205` ou `92213`.

![Dashboard mostrando 92213 nível 15 e execução limpa do SCA](../evidence/fase4/fase4-siem01-dashboard-regressao-92213-e-sca.png)
*Evidência: Dashboard exibindo exatamente 1 alerta `92213` (nível `15`) às `12:05:11.008` seguido da execução do SCA (`19009`) às `12:05:19.334` sem disparar nenhum FP.*

### 5.3 Verificação consolidada em `alerts.json` (janela `11:44:13`–`12:08:30`)

![Validação consolidada pós-tuning no alerts.json do SIEM01](../evidence/fase4/fase4-siem01-validacao-pos-tuning-json.png)
*Evidência: leitura direta do `alerts.json` pós-tuning provando `0` alertas das regras/casos suprimidos (`510`, `61640`, `92066`, `92201`, `92205`, `92217` Defender, `86601` Spotify, `100519` host admin e `100510` UDP), enquanto `100519`/`100520` (rede) e `92213` em `soclab-regressao-fase4.ps1` (endpoint) dispararam com precisão.*

---

## 6. Marcos concluídos na Fase 4

- Baseline completo de `33.565` alertas históricos auditado com separação rigorosa entre falsos positivos e verdadeiros positivos.
- `9` intervenções cirúrgicas de tuning instaladas em produção no `SIEM01` (`100509`/`100510` em `windows-firewall_rules.xml` e `100580`–`100587` em `tuning_fp_rules.xml`).
- Redução comprovada de **`-45,5%` nos alertas de nível >= 6** (`5.484 → 2.987`) e **`0` regressões** validadas offline (`wazuh-logtest`) e ao vivo (`KALI01` + `DC01` + execução real do módulo SCA).
- Evidências sanitizadas organizadas em [`evidence/fase4/`](../evidence/fase4/) e lições técnicas registradas em [`docs/troubleshooting.md`](troubleshooting.md).
- Snapshots `fase4-tuning-ok` criados com as VMs desligadas antes de iniciar a **Fase 5**.
