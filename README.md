<div align="center">

# 🖨️ Control Paper — Agentes

**Agente Linux do [Control Paper](https://app.controlpaper.com.br)**
estação e servidor de impressão CUPS · mesmas regras do agente Windows 1.2.1

![Linux](https://img.shields.io/badge/Linux-.deb%20%7C%20.rpm-0067c0?logo=linux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-0067c0?logo=python&logoColor=white)
![Build](https://img.shields.io/badge/build-GitHub%20Actions-0067c0?logo=githubactions&logoColor=white)

</div>

---

## Como funciona

```
 Usuário manda imprimir
          │
          ▼
 ┌──────────────────┐   fila segura o trabalho   ┌──────────────────────────┐
 │ Spooler / CUPS   │ ─────────────────────────▶ │  Agente Control Paper    │
 └──────────────────┘                             │  • quem é o usuário?     │
          ▲                                       │  • tem cota? é colorida? │
          │  libera ou cancela                    │  • política da impressora│
          └────────────────────────────────────── │  • conta páginas e cor   │
                                                  └────────────┬─────────────┘
                                                               │ HTTPS
                                                               ▼
                                                  ┌──────────────────────────┐
                                                  │ Portal (Vercel+Supabase) │
                                                  │ cotas · logs · leituras  │
                                                  └──────────────────────────┘
```

- **Nada depende do driver da impressora**: contadores e status são lidos pela rede (SNMP).
- **Funciona sem internet**: decide pelo cache local (protegido contra edição) e envia tudo quando a conexão volta.
- **Atualiza sozinho**: só instala pacote com SHA-256 conferido e (no Linux) assinatura GPG válida.

## Pastas

| Pasta | O que é |
|---|---|
| `linux/controlpaper_linux/` | o agente (serviço, CUPS, contagem, cofre, atualizador) |
| `linux/compartilhado/` | regras comuns copiadas **sem alteração** do agente Windows (cota, cor, SNMP, servidor) |
| `linux/sessao/` | app da bandeja/login de cada usuário |
| `linux/empacotamento/` | systemd, scripts e configuração do `.deb`/`.rpm` |
| `linux/testes/` | testes de unidade e de integração com CUPS |
| `.github/workflows/` | build automático (GitHub Actions) |

## Linux

### Instalar

```bash
# Ubuntu 22.04+ / Debian 11+
sudo apt install ./controlpaper_1.2.1-1_amd64.deb

# RHEL / Rocky / Alma 9+, Fedora
sudo dnf install ./controlpaper-1.2.1-1.x86_64.rpm
```

### Usar

| Comando | Para quê |
|---|---|
| `controlpaper diagnostico` | confere CUPS, filas, Ghostscript, assinatura e portal |
| `controlpaper status` | situação do serviço |
| `sudo controlpaper modo servidor` | vira servidor de impressão (filas compartilhadas) |
| `sudo controlpaper registrar CP-SRV-...` | registra o servidor no portal |
| `sudo controlpaper modo estacao` | volta ao modo estação (padrão) |

No modo estação, cada usuário vê o ícone do Control Paper na bandeja e entra com o login do portal na primeira impressão.

### Segurança

- O serviço roda como usuário **`controlpaper`** (sem root, sem login), com o systemd endurecido (`ProtectSystem=strict`, sem capabilities).
- O CUPS segura todo trabalho (`job-hold-until=indefinite`) e uma política própria impede o usuário de liberar o próprio trabalho.
- Segredos locais cifrados com AES-256-GCM; a chave da máquina fica no `systemd-creds` (TPM2 quando existe).
- A atualização automática só instala pacote com SHA-256 e assinatura GPG válidos (sem chave GPG ela fica desligada).

### Gerar uma versão

1. Mude `VERSAO_AGENTE` em `linux/controlpaper_linux/config.py` (hoje **1.2.1**, igual ao Windows).
2. Crie a tag `linux-v<versão>` (ex.: `linux-v1.2.1`) em **Releases → Draft a new release**.
3. O GitHub Actions testa, gera, assina, instala em 5 distribuições e publica a Release.

Secret obrigatório (**Settings → Secrets and variables → Actions**): `CP_AGENT_SECRET` = o **mesmo** AGENT_SECRET da Vercel. Opcionais (atualização automática): `CP_GPG_CHAVE_PRIVADA` e `CP_GPG_SENHA`.

## O que nunca entra neste repositório

`segredos_build.py` · o AGENT_SECRET · `*.pem` · `*.pfx` · chaves GPG privadas · pacotes `.deb/.rpm` — o `.gitignore` e o workflow bloqueiam.

---

<div align="center"><sub>Control Paper · Fortaleza/CE · uso restrito (ver LICENCA.txt)</sub></div>
