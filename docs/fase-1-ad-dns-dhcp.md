# Fase 1: Infraestrutura base (Active Directory, DNS, DHCP e GPOs)

Nesta fase foi montada a base corporativa do laboratório: o controlador de domínio **`DC01`** (Windows Server 2022) provendo **AD DS**, **DNS** e **DHCP**, a estrutura organizacional seguindo boas práticas (OUs e grupos no modelo AGDLP), as **GPOs** de telemetria e o ingresso da estação **`WIN11-CLI01`** (Windows 11 Pro) no domínio `soclab.local`.

---

## 1. Controlador de domínio (`DC01`)

| Item | Configuração |
|---|---|
| Hostname / FQDN | `DC01` / `dc01.soclab.local` |
| Sistema operacional | Windows Server 2022 Standard Evaluation (`10.0.20348.587`, Desktop Experience) |
| IP estático (`VMnet2`) | `10.10.10.10/24` |
| Domínio / NetBIOS | `soclab.local` / `SOCLAB` |
| Roles instaladas | AD DS, DNS, DHCP, File and Storage Services |

A promoção a Domain Controller e a instalação das roles foram realizadas pela interface gráfica do **Server Manager** (em `2026-11-16`), validadas posteriormente via PowerShell e ferramentas administrativas.

![Roles ativas no Server Manager do DC01](../evidence/fase1/fase1-dc01-server-manager-roles.png)
*Evidência: Server Manager do `DC01` exibindo as quatro roles instaladas e saudáveis (`AD DS`, `DHCP`, `DNS` e `File and Storage Services`).*

---

## 2. DHCP e DNS (`LAB-LAN`)

O serviço DHCP nativo do VMware na `VMnet2` foi desativado para que toda a atribuição de endereços e o registro DNS dinâmico ficassem sob controle do `DC01`:

- **Escopo DHCP:** `[10.10.10.0] LAB-LAN`
- **Faixa distribuída:** `10.10.10.100` a `10.10.10.150`
- **DNS entregue pelo escopo:** `10.10.10.10` (`dc01.soclab.local`)

Após a instalação do `WIN11-CLI01` (`2026-11-18`), a estação recebeu o endereço `10.10.10.100` via DHCP, ingressou no domínio `soclab.local` e passou a aparecer nos leases ativos do `DC01`.

![Address Leases no console DHCP do DC01](../evidence/fase1/fase1-dc01-dhcp-lease-win11.png)
*Evidência: console DHCP do `dc01.soclab.local` mostrando o escopo `[10.10.10.0] LAB-LAN` com o lease ativo `10.10.10.100` atribuído a `WIN11-CLI01.soclab.local`.*

---

## 3. Estrutura do Active Directory (OUs, grupos AGDLP e usuários)

Para simular uma organização real e facilitar a aplicação granular de GPOs, foi criada a OU raiz **`SOCLAB-Corp`** com quatro sub-OUs:

```text
soclab.local
├── Domain Controllers
│   └── DC01
└── SOCLAB-Corp
    ├── Computadores
    │   └── WIN11-CLI01
    ├── Grupos
    │   ├── GG-FINANCEIRO
    │   ├── GG-RH
    │   └── GG-TI
    ├── Servidores
    └── Usuarios
        ├── ana.silva      (GG-RH)
        ├── bruno.costa    (GG-TI)
        ├── carla.souza    (GG-FINANCEIRO)
        └── svc.backup     (conta de serviço — alvo futuro de Kerberoasting T1558.003)
```

- Os grupos seguem a convenção **AGDLP** (*Account → Global Group → Domain Local Group → Permission*), iniciando pelos grupos globais de departamento (`GG-RH`, `GG-TI`, `GG-FINANCEIRO`).
- O computador `WIN11-CLI01` foi movido do container padrão `Computers` para `SOCLAB-Corp\Computadores`, permitindo que receba as GPOs vinculadas à OU corporativa.

![Estrutura de OUs SOCLAB-Corp no ADUC](../evidence/fase1/fase1-dc01-ad-ou-soclab-corp.png)
*Evidência: Active Directory Users and Computers (`DC01.soclab.local`) mostrando a OU `SOCLAB-Corp` e suas sub-OUs `Computadores`, `Grupos`, `Servidores` e `Usuarios`.*

![Grupos globais AGDLP no ADUC](../evidence/fase1/fase1-dc01-ad-grupos-agdlp.png)
*Evidência: grupos de segurança globais `GG-FINANCEIRO`, `GG-RH` e `GG-TI` dentro de `SOCLAB-Corp\Grupos`.*

---

## 4. Políticas de Grupo (GPOs) de auditoria e firewall

Foram criadas duas GPOs dedicadas à visibilidade de SOC, vinculadas às OUs **`Domain Controllers`** e **`SOCLAB-Corp`**:

| GPO | Finalidade | OUs vinculadas |
|---|---|---|
| `GPO-SOC-Auditoria-Avancada` | Habilita auditoria avançada do Windows (logon/logoff, criação de processos, alterações no AD, eventos Kerberos) para alimentar o SIEM | `Domain Controllers`, `SOCLAB-Corp` |
| `GPO-SOC-Firewall-Log` | Habilita o registro de pacotes descartados (`DROP`) e conexões permitidas (`ALLOW`) nos perfis do Windows Firewall em `%systemroot%\system32\logfiles\firewall\pfirewall.log` (`32767` KB) | `Domain Controllers`, `SOCLAB-Corp` |

![GPOs vinculadas no Group Policy Management](../evidence/fase1/fase1-dc01-gpo-vinculos.png)
*Evidência: Group Policy Management em `soclab.local` exibindo `GPO-SOC-Auditoria-Avancada` e `GPO-SOC-Firewall-Log` habilitadas e vinculadas a `Domain Controllers` e `SOCLAB-Corp`.*

---

## 5. Verificações e pontos de atenção registrados

- **Teste `dcdiag` após promoção do DC:** logo após a promoção, o único teste reprovado foi `DFSREvent` (eventos `1202`/`6104` do DFSR). Como há apenas um controlador de domínio e os compartilhamentos `SYSVOL` e `NETLOGON` estavam íntegros, o alerta cessou após a estabilização inicial (detalhado em [`docs/troubleshooting.md`](troubleshooting.md)).
- **Relógio do `DC01`:** inicialmente adiantado ~5 horas; corrigido e padronizado em todas as VMs em `2026-11-24` para `UTC-3`.
- **Verificação da política efetiva do Windows Firewall:** `netsh advfirewall show allprofiles logging` não refletia as configurações aplicadas por GPO; a confirmação efetiva foi feita no PowerShell com `Get-NetFirewallProfile -PolicyStore ActiveStore`.
