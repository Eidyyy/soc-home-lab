# Playbook de Investigação e Resposta a Incidentes (SOC Home Lab)

Guia prático de referência cruzada para os cenários do **SOC Home Lab** (`10.10.10.0/24` / domínio `soclab.local`), reunindo o fluxo padrão de **investigação de IP desconhecido**, **contenção inicial** e **hardening transversal** aplicável a qualquer alerta de severidade alta/crítica no Wazuh.

---

## 1. Como investigar um IP suspeito na rede

Quando o SIEM ou o IDS acusa tráfego malicioso envolvendo um IP desconhecido (como `10.10.10.66` nos cenários do lab), o roteiro de investigação varia conforme a origem seja **interna** (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) ou **externa** (IP público na internet).

### 1.1 IP interno (rede corporativa / LAN)

O objetivo é descer camada por camada — **IP → Hostname/Inventário → Endereço MAC → Porta física do Switch / Usuário**:

1. **Servidor DHCP, DNS e Inventário (AD / EDR / CMDB):**
   - Consultar as **concessões ativas (*Leases*) e logs do DHCP** (no lab, no `DC01`) para verificar qual *hostname* e qual endereço MAC receberam aquele IP na janela do incidente.
   - **Sinal de alerta importante:** se o IP **não constar no DHCP** (caso do `10.10.10.66`, configurado estaticamente), trata-se de forte indício de **dispositivo não gerenciado (*rogue device*)** ou máquina configurada manualmente fora do padrão corporativo.
   - Conferir DNS reverso (`nslookup <IP>`), objetos no Active Directory e a lista de agentes do SIEM/EDR (`sudo /var/ossec/bin/agent_control -l`) para confirmar se o host é gerenciado.
2. **Tabela ARP (`arp -a` no Windows · `ip neigh` no Linux / roteador):**
   - A tabela ARP nos hosts vizinhos ou no gateway da sub-rede traduz o **IP → Endereço MAC** (ex.: `00:0c:29:xx:xx:xx`).
   - Os 3 primeiros octetos do MAC (**OUI**) revelam o **fabricante** da interface de rede (ex.: `00:0c:29` = VMware; Dell, Lenovo, Apple, Intel, Raspberry Pi), ajudando a distinguir rapidamente uma VM, um notebook corporativo ou um dispositivo pessoal espetado na rede.
3. **Switches da VLAN / Controladora Wi-Fi (`show mac address-table`):**
   - Com o endereço MAC em mãos, consultar a tabela CAM dos switches da VLAN (ou a controladora wireless) para localizar **em qual porta física** (ex.: `Gi0/14`) ou *Access Point* o dispositivo está conectado — chegando à sala/tomada/hipervisor e permitindo **desabilitar a porta** para contenção imediata.
4. **Pivotagem histórica no SIEM (`Wazuh`) e logs do AD:**
   - Pesquisar o IP suspeito em uma janela mais ampla (últimas `24 h` a `7 dias`) para reconstruir todo o histórico dele na rede:
     - Quais contas autenticaram a partir desse IP (`4624`, `4625`, `4769`)?
     - Quais hosts internos se comunicaram com ele (`pfirewall.log`, Suricata `eve.json`, Sysmon `Event ID 3`)?
     - Quais ferramentas, compartilhamentos ou *banners* apareceram (`ADMIN$`, `C$`, `User-Agent`, `ET SCAN`, `ET HUNTING`)?

### 1.2 IP externo (público na internet)

Em comunicações com IPs públicos (ex.: servidores C2, VPS de exfiltração ou scanners externos), não se busca em tabela ARP local — faz-se **enriquecimento de Threat Intelligence (OSINT)** e correlação de perímetro:

1. **WHOIS e ASN:** identificar país, organização responsável e tipo de infraestrutura (provedor residencial, nuvem pública, VPS comercial ou *bulletproof hosting*).
2. **Reputação em fontes abertas:** consultar **VirusTotal**, **AbuseIPDB**, **Shodan**, **Censys** e **GreyNoise** para checar se o IP já é associado a scanners conhecidos, C2, phishing ou malware, e quais serviços/portas expõe.
3. **Logs de firewall de borda, proxy web e DNS:** levantar **todas** as estações internas que falaram com esse IP/domínio, a recorrência das conexões (*beaconing*) e o **volume total de bytes enviados (*egress*)** para dimensionar eventual vazamento.

---

## 2. Fluxo padrão de contenção e preservação de evidências

Em um incidente real envolvendo credenciais comprometidas, movimentação lateral, persistência ou exfiltração:

1. **Isolar os hosts afetados:** desconectar a estação comprometida da rede (via EDR ou porta do switch) e bloquear o IP de origem/destino no firewall, **evitando desligar a máquina abruptamente** caso seja necessário preservar memória RAM e conexões ativas para perícia.
2. **Revogar credenciais e sessões:** redefinir senhas das contas afetadas (incluindo contas de serviço como `svc.backup` quando houver Kerberoasting), invalidar tickets Kerberos/tokens ativos e verificar se novas contas ou privilégios foram adicionados no AD.
3. **Varrer mecanismos de persistência e artefatos de staging:**
   - Tarefas agendadas fora de `\Microsoft\Windows\` (`Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' }`).
   - Serviços recém-criados (`Event ID 7045`), arquivos temporários em `C:\Temp\`, `C:\Users\Public\` e `C:\Windows\Temp\*.tmp`, e histórico de comandos (`ConsoleHost_history.txt`).
4. **Dimensionar o escopo do impacto:** correlacionar eventos de logon (`4624`), acesso a compartilhamentos (`5140`), consultas DNS (`Sysmon 22`) e transferências de rede (`Suricata`) para confirmar quais dados foram acessados ou exfiltrados (requisito essencial para avaliação de impacto regulatório / LGPD).

---

## 3. Recomendações transversais de hardening

- **Menor privilégio e isolamento de administração (*Tiering* + Windows LAPS):** remover privilégios permanentes de Administrador local de contas cotidianas, impedir reutilização de hashes locais entre estações e migrar contas de serviço para **gMSA** ou senhas longas com **AES256** (desabilitando RC4 `0x17`).
- **Segmentação interna e filtro de saída (*Egress Filtering*):**
  - Restringir `445/tcp` (SMB) e `3389/tcp` (RDP) entre estações de trabalho no Firewall do Windows.
  - Bloquear conexões HTTP/HTTPS diretas para IPs literais e portas não padrão (`8080`, `8443`, `9001`, `4444`) a partir de estações, exigindo proxy autenticado com inspeção TLS.
  - Permitir consultas DNS (`53/udp` e `53/tcp`) na saída da rede **exclusivamente** a partir dos servidores DNS autorizados (`DC01`), bloqueando DNS direto de estações para destinos externos ou não autorizados.
- **Auditoria avançada consistente via GPO:** manter todas as subcategorias críticas configuradas juntas em *Advanced Audit Policy Configuration* (`Audit Logon`, `Audit File Share`, `Audit Other Object Access Events`, `Audit Kerberos Service Ticket Operations`) para evitar sobrescrita silenciosa da política legada.
- **Defesa em profundidade (Endpoint + Rede):** manter **Sysmon** (atribuição de processo/usuário mesmo sob HTTPS/DoH) e **Suricata** (visibilidade L7, assinaturas ET Open e cobertura de dispositivos sem agente e processos efêmeros) integrados ao SIEM com regras de **análise heurística**.
