# UmberFinchScan

Ferramenta portátil que procura neste computador qualquer **presença ou histórico** do **Umber Finch** — o módulo de checagem de dispositivo que a Anthropic embutiu no Claude Desktop entre **15 e 27/12/2026** e removeu a partir da versão **20.3155.2** — e emite um relatório (HTML + JSON).

- **Somente leitura**: não apaga, não altera, não envia nada.
- **Portátil**: um único `.exe` em .NET Framework 4.0, que já existe em qualquer Windows 7 SP1 ou mais novo. Não precisa instalar nada.
- **Independente da máquina**: não depende de caminhos ou de dados desta máquina; pode ser copiado para qualquer PC.

## Como usar

```
escanear.cmd                varredura normal (recomendada)
escanear-admin.cmd          idem, pedindo elevação (lê BAM, Prefetch, WindowsApps)
```

Sem administrador a ferramenta funciona, mas BAM e Prefetch ficam de fora — o próprio relatório avisa nos "Observações e limitações".

Opções (`escanear.cmd /help`):

| Opção | Efeito |
|---|---|
| `/rapido` | não varre nomes de arquivo no disco inteiro (só locais conhecidos) |
| `/profundo` | varre conteúdo em toda a máquina (lento) |
| `/discos C,D` | discos a varrer (padrão: todos os fixos) |
| `/pasta <dir>` | pasta extra para varrer |
| `/saida <dir>` | onde gravar o relatório (padrão: `Desktop\umber-finch-relatorios`) |
| `/abrir` | abre o HTML ao terminar |
| `/nohtml` `/nojson` | não gerar aquele formato |

Código de saída: `0` limpo · `1` atenção · `2` achado (serve para automação).

## O que ele verifica

1. **Pacotes MSIX/Store do Claude** (registro AppModel): versão instalada, pasta real do pacote, tamanho, procura de `umber-finch` pelo nome.
2. **Instalações clássicas** (Electron/Squirrel): `%LOCALAPPDATA%\AnthropicClaude`, `Programs\Claude`, etc.
3. **Pastas de dados e logs** do Claude: atividade dentro da janela 15–27/12/2026 e varredura de conteúdo dos logs.
4. **Registro**: desinstalação, MUICache (instaladores executados), BackgroundAccessApplications, PushNotifications, CommitHistory, protocolo `claude://`, host de navegador.
5. **Provas de execução**: Prefetch, BAM, UserAssist, Amcache, processos em execução.
6. **Instaladores esquecidos** em Temp/Downloads e na Lixeira.
7. **Claude Code (CLI)**: apenas contextualiza (o módulo não foi distribuído nele).
8. **Nomes de arquivo** no disco inteiro: procura `umber` + `finch` no nome.
9. **Conteúdo** das pastas do Claude, incluindo a pasta real do pacote MSIX (obtida do registro, porque `C:\Program Files\WindowsApps` não é listável sem elevação).

### Padrões de conteúdo

- **Fortes (Artefato = crítico)**: `umber-finch`, `umber_finch`, `umberfinch`, `umber finch`, `4002574122`.
- **Fracos (nota)**: `device_check_token`, `deviceCheck`, `device_check`, `risk-control`, `fraudpreventiontest`.

`device_check_token` é um **residual conhecido**: a build corrigida 20.3155.2 ainda chama esse endpoint. Sozinho **não** indica o módulo — o relatório diz isso explicitamente.

## Vereditos

| Veredito | Significado |
|---|---|
| **ARTEFATO ENCONTRADO** | arquivo com nome do módulo ou assinatura forte encontrado |
| **EXPOSIÇÃO POSSÍVEL** | Claude Desktop instalado em versão anterior à correção |
| **ATENÇÃO** | atividade do Claude Desktop entre 15 e 27/12/2026 |
| **LIMPO** | Claude Desktop presente, versão corrigida, sem artefatos |
| **SEM CLAUDE DESKTOP** | o módulo não pode ter sido instalado por este caminho |

## O que o relatório NÃO prova

- Ausência de arquivo não prova ausência de execução: o módulo era criptografado, podia ser apagado por atualização e não deixava cópia permanente.
- O módulo não gravava teclas; contava eventos de teclado/mouse por 5 s.
- Histórico de execução tem prazo (BAM ~7 dias, Amcache ~30 dias); Prefetch pode estar desligado.
- Disco formatado apaga qualquer vestígio.

## Compilar

```
compila.cmd
```

Usa o `csc.exe` do .NET Framework já presente no Windows (`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`). Sem dependências externas.

## Estrutura

```
ferramentas/umber-finch-scan/
  umber-finch-scan.exe     executável compilado
  compila.cmd              script de build
  escanear.cmd             launcher normal
  escanear-admin.cmd       launcher com elevação
  LEIA-ME.md               este arquivo
  Fonte/UmberFinchScan.cs  código-fonte (C#)
```

## Autores

- Criado por Joao Barbosa ([@obarbosa2020](https://github.com/obarbosa2020)).
- Co-autor: **DeepSeek V4.1 Flash 1214** (assistente de IA).

## Referências

- Anthropic Help Center — *Removing a fraud prevention test from Claude* (29/12/2026)
- LiteLoaderCC — *claude-risk-control-report* (análise do `umber-finch.bin`)
- The Crosscheck — checagem dos números divulgados (136 campos, teclas)
