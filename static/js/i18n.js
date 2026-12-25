// English is the source language, in the page and in the API. Portuguese is
// looked up by the English text, so a missing entry falls back to English.
const I18n = (() => {
    "use strict";
    const KEY = "security-lang";

    const pt = {
        // Page
        "GFONSECA Security: see what your server shows the internet": "GFONSECA Security: veja o que seu servidor mostra para a internet",
        "Sections": "Seções",
        "Language": "Idioma",
        "Results": "Resultados",
        "What it checks": "O que verifica",
        "Real ports": "Portas reais",
        "Deep analysis": "Análise profunda",
        "Questions": "Dúvidas",
        "Switch between light and dark": "Alternar entre claro e escuro",
        "See what your server shows the internet.": "Veja o que seu servidor mostra para a internet.",
        "Enter a domain or IP. You see the ports that are really online, the known vulnerabilities and what to fix first.": "Digite um domínio ou IP. Você vê as portas que estão mesmo no ar, as vulnerabilidades conhecidas e o que corrigir primeiro.",
        "Domain or IP": "Domínio ou IP",
        "Analyze": "Analisar",
        "Free": "Grátis",
        "No sign-up": "Sem cadastro",
        "Code on GitHub": "Código no GitHub",
        "What to fix first": "O que corrigir primeiro",
        "What do you want to find out?": "O que você quer descobrir?",
        "One search answers all of it.": "Uma busca responde tudo.",
        "What is open on my server?": "O que está aberto no meu servidor?",
        "Ports that answer, with the service and version behind each one.": "Portas que respondem, com o serviço e a versão de cada uma.",
        "Exposed ports": "Portas expostas",
        "Is any version vulnerable?": "Alguma versão tem falha conhecida?",
        "Known CVEs, whether they are being exploited and which version fixes them.": "CVEs conhecidos, se já são explorados e qual versão corrige.",
        "Is my site well configured?": "Meu site está bem configurado?",
        "HTTPS, certificate, TLS versions, cookies and security headers.": "HTTPS, certificado, versões de TLS, cookies e cabeçalhos de segurança.",
        "Site and TLS": "Site e TLS",
        "Can someone send email in my name?": "Alguém consegue mandar e-mail em meu nome?",
        "SPF and DMARC, next to the DNS records of the domain.": "SPF e DMARC, junto com os registros DNS do domínio.",
        "DNS and email": "DNS e e-mail",
        "Behind Cloudflare, every site seems to have 13 open ports. Here you see the real ones.": "Atrás do Cloudflare, todo site parece ter 13 portas abertas. Aqui você vê as reais.",
        "Cloudflare accepts connections on these ports even when nothing is behind them. Each one is tested with a real request before it goes on the list.": "O Cloudflare aceita conexão nessas portas mesmo sem nada por trás. Cada uma é testada com uma requisição real antes de entrar na lista.",
        "If the server answered, the port shows up as online.": "Se o servidor respondeu, a porta aparece como online.",
        "If only Cloudflare answered, it is left out and listed separately.": "Se só o Cloudflare respondeu, ela fica de fora e é listada à parte.",
        "From the open port to what needs fixing.": "Da porta aberta ao que precisa ser corrigido.",
        "Analyze every port at once and get a single list in order of severity, each item with its fix.": "Analise todas as portas de uma vez e receba uma lista única por ordem de gravidade, cada item com a correção.",
        "What was observed is kept apart from what was only inferred from the version.": "O que foi observado fica separado do que só foi deduzido pela versão.",
        "FTP, SSH, mail, Redis, HTTP and TLS get checks of their own.": "FTP, SSH, e-mail, Redis, HTTP e TLS têm verificações próprias.",
        "Export the server report as PDF and send it to whoever will fix it.": "Exporte o relatório do servidor em PDF e mande para quem vai corrigir.",
        "Why not just use a port scanner?": "Por que não usar só um scanner de portas?",
        "Simple port scanner": "Scanner de portas simples",
        "Site behind Cloudflare": "Site atrás do Cloudflare",
        "Lists ports that are not yours": "Lista portas que não são suas",
        "Lists only what really answers": "Lista só o que responde de verdade",
        "Open port": "Porta aberta",
        "Number and service name": "Número e nome do serviço",
        "Version, known vulnerabilities and configuration": "Versão, falhas conhecidas e configuração",
        "Vulnerabilities": "Vulnerabilidades",
        "You look them up yourself": "Você pesquisa por conta própria",
        "Sorted, with those already exploited highlighted": "Em ordem, com destaque para as já exploradas",
        "Next step": "Próximo passo",
        "Up to you": "Por sua conta",
        "How to fix each item": "Como corrigir cada item",
        "Good to know": "Bom saber",
        "Can I analyze any site?": "Posso analisar qualquer site?",
        "Analyze only what is yours or what you have permission to test. The scan connects to the ports of the target, and its owner can see that.": "Analise só o que é seu ou o que você tem permissão para testar. O scan se conecta às portas do alvo, e o dono consegue ver isso.",
        "Can the analysis take my server down?": "A análise pode derrubar meu servidor?",
        "It is made to be light: it connects, reads what the service discloses and disconnects. It does not exploit flaws or guess passwords. On FTP, it tries the public anonymous login.": "Ela é feita para ser leve: conecta, lê o que o serviço informa e desconecta. Não explora falhas nem tenta adivinhar senhas. No FTP, testa o login anônimo, que é público.",
        "Does a listed CVE mean I am vulnerable?": "CVE na lista quer dizer que estou vulnerável?",
        "Not always. The match is made by version, and Linux distributions often fix flaws without changing the number. Use the list to know where to look first.": "Nem sempre. A comparação é pela versão, e distribuições Linux costumam corrigir falhas sem mudar o número. Use a lista para saber onde olhar primeiro.",
        "What do you keep about me?": "O que vocês guardam sobre mim?",
        "There is no account. The server log records your IP and the address analyzed, to prevent abuse. Reports are not saved: copy or export yours before leaving.": "Não há conta. O log do servidor registra seu IP e o endereço analisado, para evitar abuso. Os relatórios não são salvos: copie ou exporte o seu antes de sair.",
        "What are the limits?": "Quais são os limites?",
        "5 scans and 10 deep analyses per minute, one at a time. About 110 of the most common ports are checked, not all 65,535.": "5 scans e 10 análises profundas por minuto, um por vez. São verificadas cerca de 110 das portas mais comuns, não todas as 65.535.",
        "Find out before someone else does.": "Descubra antes que outra pessoa descubra.",
        "Analyze my server": "Analisar meu servidor",
        "Free and no sign-up.": "Grátis e sem cadastro.",
        "Source code on GitHub": "Código-fonte no GitHub",

        // Scan
        "Exposed Ports": "Portas expostas",
        "Initializing scan...": "Iniciando o scan...",
        "Scanning ports...": "Verificando as portas...",
        "Scanning...": "Verificando...",
        "Scan completed": "Scan concluído",
        "Scan failed": "O scan falhou",
        "Analyze all ports": "Analisar todas as portas",
        "Server report": "Relatório do servidor",
        "Export server report (PDF)": "Exportar relatório do servidor (PDF)",
        "Site and domain": "Site e domínio",
        "could not be analyzed:": "não pôde ser analisada:",
        "Waiting for the limit of analyses per minute...": "Aguardando o limite de análises por minuto...",
        "Online": "Online",
        "Unknown": "Desconhecido",
        "Unknown service": "Serviço desconhecido",
        "No online services detected on the ports checked.": "Nenhum serviço online nas portas verificadas.",
        "These ports accept the connection and close it without answering, usually a firewall or proxy.": "Essas portas aceitam a conexão e fecham sem responder, em geral por causa de um firewall ou proxy.",
        "Analyzing...": "Analisando...",
        "Queued": "Na fila",
        "Starts after the scan": "Começa após o scan",
        "Try again": "Tentar de novo",
        "View report": "Ver relatório",
        "Close report": "Fechar relatório",
        "Starting...": "Iniciando...",
        "Waiting for the previous analysis...": "Aguardando a análise anterior...",
        "Waiting for the port scan to finish...": "Aguardando o fim do scan de portas...",

        // Cards
        "WHOIS Registry": "Registro WHOIS",
        "Location": "Localização",
        "HTTP Security": "Segurança HTTP",
        "DNS Records": "Registros DNS",
        "Email": "E-mail",
        "SSL Certificate": "Certificado SSL",
        "Organization": "Organização",
        "AS Number": "Número AS",
        "Country": "País",
        "City": "Cidade",
        "Region": "Região",
        "A Record": "Registro A",
        "AAAA Record": "Registro AAAA",
        "None": "Nenhum",
        "Present": "Presente",
        "Missing": "Ausente",
        "SSL not detected": "SSL não detectado",
        "Issuer": "Emissor",
        "Expiration": "Validade",
        "Protocol": "Protocolo",
        "Trusted": "Confiável",
        "Yes": "Sim",
        "No": "Não",
        "No (self-signed, expired or name mismatch)": "Não (autoassinado, vencido ou de outro nome)",
        "No web server answered": "Nenhum servidor web respondeu",
        "Status": "Status",
        "Title": "Título",
        "Server": "Servidor",
        "HTTP to HTTPS": "HTTP para HTTPS",
        "Redirects": "Redireciona",
        "No redirect": "Não redireciona",
        "Clickjacking protection": "Proteção contra clickjacking",

        // Deep analysis: report
        "Service": "Serviço",
        "Version": "Versão",
        "Greeting": "Saudação",
        "HTTP status": "Status HTTP",
        "Redirects to": "Redireciona para",
        "Login and encryption": "Login e criptografia",
        "Certificate": "Certificado",
        "Problem": "Problema",
        "Expires": "Vence em",
        "Key": "Chave",
        "Covers": "Cobre",
        "TLS versions": "Versões de TLS",
        "Security headers": "Cabeçalhos de segurança",
        "Enabled": "Ativo",
        "Enabled (insecure)": "Ativo (inseguro)",
        "Disabled": "Desativado",
        "This port is behind Cloudflare: TLS results describe the edge, and the server software is only visible if the site discloses it.": "Esta porta está atrás do Cloudflare: o resultado de TLS descreve o Cloudflare, e o software do servidor só aparece se o site informar.",
        "Software and known vulnerabilities": "Software e vulnerabilidades conhecidas",
        "No exact software version is disclosed, so CVEs cannot be checked. This does not mean there are none.": "Nenhuma versão exata é informada, então não dá para verificar CVEs. Isso não quer dizer que não existam.",
        "Nothing to fix was found in these checks.": "Nada a corrigir nestas verificações.",
        "Nothing to fix": "Nada a corrigir",
        "What to fix": "O que corrigir",
        "Copy report": "Copiar relatório",
        "Copied": "Copiado",
        "Copy failed": "Não deu para copiar",
        "critical": "crítica",
        "high": "alta",
        "medium": "média",
        "low": "baixa",
        "unknown": "sem nota",
        "By version": "Pela versão",
        "Inferred from the disclosed version, not tested": "Deduzido da versão informada, não testado",
        "End of life": "Sem suporte",
        "Supported": "Com suporte",
        "Browser library": "Biblioteca do navegador",
        "No CVE in NVD lists this version.": "Nenhum CVE do NVD lista esta versão.",
        "Potential matches by version, not confirmed by exploitation.": "Possíveis falhas pela versão, não confirmadas na prática.",
        "This is probably a Linux distribution package: fixes are often backported without changing the version, so check the distro advisory.": "Provavelmente é um pacote da distribuição Linux: as correções costumam entrar sem mudar a versão, então confira os avisos da distribuição.",
        "Exploited in the wild": "Já explorado",
        "CISA Known Exploited Vulnerabilities": "Lista de vulnerabilidades exploradas da CISA",
        "Probability of exploitation in the next 30 days": "Probabilidade de exploração nos próximos 30 dias",
        "Conditional": "Condicional",
        "Exploitability": "Explorabilidade",
        "Low": "Baixo",
        "High": "Alto",
        "Attack vector": "Vetor de ataque",
        "Network": "Rede",
        "Adjacent": "Rede adjacente",
        "Local": "Local",
        "Physical": "Físico",
        "Privileges": "Privilégios",
        "User interaction": "Interação do usuário",
        "Required": "Necessária",
        "Public exploit or PoC": "Exploit ou PoC público",
        "Patch": "Correção",
        "Search PoCs on GitHub": "Buscar PoCs no GitHub",
        "Search Exploit-DB": "Buscar no Exploit-DB",
        "Only affects some platforms or configurations": "Afeta só algumas plataformas ou configurações",
        "by version, not tested": "pela versão, não testado",
        "exploited in the wild": "já explorado",
        "Fix": "Correção",

        // Deep analysis: steps
        "Detecting service and version...": "Detectando serviço e versão...",
        "Checking FTP logins and encryption...": "Verificando logins e criptografia do FTP...",
        "Checking mail encryption...": "Verificando a criptografia do e-mail...",
        "Checking Redis authentication...": "Verificando a autenticação do Redis...",
        "Checking database access...": "Verificando o acesso ao banco de dados...",
        "Reading SSH algorithms...": "Lendo os algoritmos do SSH...",
        "Inspecting HTTP response...": "Inspecionando a resposta HTTP...",
        "Testing TLS versions, ciphers and certificate...": "Testando versões de TLS, cifras e certificado...",

        // Errors
        "Invalid domain or IP": "Domínio ou IP inválido",
        "invalid domain or IP": "Domínio ou IP inválido",
        "target resolves to a private or reserved address": "O alvo aponta para um endereço privado ou reservado",
        "could not resolve target": "Não foi possível encontrar esse endereço no DNS",
        "too many scans, wait a minute": "Muitos scans seguidos, aguarde um minuto",
        "too many analyses, wait a minute": "Muitas análises seguidas, aguarde um minuto",
        "too many requests": "Muitas requisições, aguarde um minuto",
        "scanner unavailable": "Scanner indisponível",
        "scan timed out": "O scan demorou demais e foi interrompido",
        "scan failed": "O scan falhou",
        "Analysis failed": "A análise falhou",
        "Connection lost, try again": "Conexão perdida, tente de novo",
        "Connection lost, run the scan again": "Conexão perdida, rode o scan de novo",
        "the port did not answer this time, run the scan again": "A porta não respondeu desta vez, rode o scan de novo",
        "CVE database unavailable, try again in a minute": "Base de CVEs indisponível, tente de novo em um minuto",

        // Exposure
        "Remote shell services have no encryption. Replace them with SSH.": "Serviços de shell remoto não têm criptografia. Troque por SSH.",
        "rsync can expose files without a password. Restrict it by firewall.": "O rsync pode expor arquivos sem senha. Restrinja no firewall.",
        "etcd holds cluster secrets and should be internal.": "O etcd guarda segredos do cluster e deveria ser interno.",
        "X11 lets others see and control the desktop. Keep it internal.": "O X11 permite ver e controlar a área de trabalho. Deixe só na rede interna.",
        "The kubelet API can run commands in containers. Keep it internal.": "A API do kubelet pode executar comandos nos contêineres. Deixe só na rede interna.",
        "AJP is an internal link between the web server and Tomcat. Do not expose it.": "O AJP é a ligação interna entre o servidor web e o Tomcat. Não o exponha.",
        "Solr has no authentication by default. Keep it internal.": "O Solr não tem autenticação por padrão. Deixe só na rede interna.",
        "Consul has no access control by default. Keep it internal.": "O Consul não tem controle de acesso por padrão. Deixe só na rede interna.",
        "Ollama has no authentication: anyone can use the server's models.": "O Ollama não tem autenticação: qualquer pessoa pode usar os modelos do servidor.",
        "Open, but it closes the connection without answering. It may accept only certain addresses.": "Aberta, mas fecha a conexão sem responder. Pode aceitar só certos endereços.",
        "Restricted service": "Serviço com acesso restrito",
        "Access": "Acesso",
        "Restricted: it closes the connection without answering": "Restrito: fecha a conexão sem responder",
        "Page analyzed": "Página analisada",
        "Sensitive service reachable from the internet": "Serviço sensível acessível pela internet",
        "Allow only trusted source addresses, or move it behind a VPN.": "Libere só endereços de origem confiáveis ou coloque atrás de uma VPN.",
        "FTP is obsolete and usually sends passwords in clear text. Prefer SFTP.": "FTP é obsoleto e costuma enviar senhas em texto claro. Prefira SFTP.",
        "Telnet is unencrypted. Replace it with SSH.": "Telnet não tem criptografia. Troque por SSH.",
        "RPC portmapper discloses internal services and is abused for amplification.": "O portmapper RPC revela serviços internos e é usado em ataques de amplificação.",
        "Windows RPC should not be reachable from the internet.": "O RPC do Windows não deveria ser acessível pela internet.",
        "NetBIOS should not be reachable from the internet.": "O NetBIOS não deveria ser acessível pela internet.",
        "LDAP without TLS exposes directory data and credentials.": "LDAP sem TLS expõe dados do diretório e credenciais.",
        "SMB exposed to the internet is a common ransomware entry point.": "SMB exposto na internet é uma porta de entrada comum para ransomware.",
        "Database exposed to the internet. Restrict it by firewall.": "Banco de dados exposto na internet. Restrinja no firewall.",
        "MQTT without TLS. Restrict access or use port 8883.": "MQTT sem TLS. Restrinja o acesso ou use a porta 8883.",
        "NFS should not be reachable from the internet.": "O NFS não deveria ser acessível pela internet.",
        "ZooKeeper has no authentication by default.": "O ZooKeeper não tem autenticação por padrão.",
        "Unauthenticated Docker API gives root on the host.": "A API do Docker sem autenticação dá acesso root ao host.",
        "RDP is a frequent brute-force target. Put it behind a VPN.": "RDP é alvo frequente de força bruta. Coloque atrás de uma VPN.",
        "Kibana should sit behind authentication or a VPN.": "O Kibana deveria ficar atrás de autenticação ou VPN.",
        "Message broker exposed to the internet.": "Servidor de mensagens exposto na internet.",
        "VNC is a frequent brute-force target. Put it behind a VPN.": "VNC é alvo frequente de força bruta. Coloque atrás de uma VPN.",
        "WinRM over HTTP should not be reachable from the internet.": "O WinRM via HTTP não deveria ser acessível pela internet.",
        "Redis is meant for trusted networks only.": "O Redis foi feito só para redes confiáveis.",
        "Kubernetes API reachable from the internet. Restrict source addresses.": "API do Kubernetes acessível pela internet. Restrinja os endereços de origem.",
        "Elasticsearch exposed to the internet often leaks data.": "Elasticsearch exposto na internet costuma vazar dados.",
        "Elasticsearch transport port should be internal.": "A porta de transporte do Elasticsearch deveria ser interna.",
        "Memcached has no authentication and is abused for amplification.": "O Memcached não tem autenticação e é usado em ataques de amplificação.",
        "RabbitMQ management console exposed to the internet.": "Painel do RabbitMQ exposto na internet.",

        // TLS
        "Obsolete TLS versions enabled": "Versões obsoletas de TLS ativas",
        "Accept only TLS 1.2 and 1.3.": "Aceite só TLS 1.2 e 1.3.",
        "In Cloudflare, set SSL/TLS > Edge Certificates > Minimum TLS Version to 1.2.": "No Cloudflare, em SSL/TLS > Edge Certificates, defina Minimum TLS Version como 1.2.",
        "Weak TLS ciphers accepted": "Cifras TLS fracas aceitas",
        "Disable RC4 and 3DES cipher suites.": "Desative as cifras RC4 e 3DES.",
        "Certificate expired": "Certificado vencido",
        "Renew the certificate.": "Renove o certificado.",
        "Certificate not trusted": "Certificado não confiável",
        "Install a certificate from a public CA that covers this hostname, with its full chain.": "Instale um certificado de uma CA pública que cubra este domínio, com a cadeia completa.",
        "Check why automatic renewal has not run.": "Veja por que a renovação automática não rodou.",
        "Weak certificate key": "Chave de certificado fraca",
        "Reissue with RSA 2048 or ECDSA P-256.": "Emita de novo com RSA 2048 ou ECDSA P-256.",
        "It is expired or not valid yet": "Está vencido ou ainda não é válido",
        "It is self-signed": "É autoassinado",
        "Its issuer is unknown or the intermediate certificate is missing": "O emissor é desconhecido ou falta o certificado intermediário",

        // SSH
        "Vulnerable to Terrapin (CVE-2023-48795)": "Vulnerável ao Terrapin (CVE-2023-48795)",
        "The handshake offers an affected cipher without strict key exchange, so a man in the middle can drop messages.": "O handshake oferece uma cifra afetada sem a troca de chaves estrita, então alguém no meio do caminho pode descartar mensagens.",
        "Update the SSH server, or disable chacha20-poly1305 and CBC ciphers with ETM MACs.": "Atualize o servidor SSH ou desative chacha20-poly1305 e as cifras CBC com MACs ETM.",
        "Weak SSH algorithms offered": "Algoritmos SSH fracos oferecidos",
        "Remove them from KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs in sshd_config.": "Remova de KexAlgorithms, HostKeyAlgorithms, Ciphers e MACs no sshd_config.",

        // HTTP
        "Page served without encryption": "Página servida sem criptografia",
        "Anyone on the network path can read or change it.": "Quem estiver no caminho da rede pode ler ou alterar o conteúdo.",
        "Redirect every HTTP request to HTTPS.": "Redirecione toda requisição HTTP para HTTPS.",
        "Missing security headers": "Faltam cabeçalhos de segurança",
        "Add them on the web server or proxy, for every response.": "Adicione no servidor web ou no proxy, em todas as respostas.",
        "HSTS lifetime too short": "Duração do HSTS muito curta",
        "Raise max-age to 31536000 (one year).": "Aumente o max-age para 31536000 (um ano).",
        "Content-Security-Policy allows inline scripts": "Content-Security-Policy permite scripts inline",
        "'unsafe-inline' cancels most of its protection against XSS.": "'unsafe-inline' anula a maior parte da proteção contra XSS.",
        "Replace it with nonces or hashes.": "Troque por nonces ou hashes.",
        "Cookies without protection flags": "Cookies sem atributos de proteção",
        "Set Secure on all cookies, and HttpOnly on those JavaScript does not need.": "Use Secure em todos os cookies e HttpOnly nos que o JavaScript não precisa ler.",
        "Scripts loaded over plain HTTP": "Scripts carregados por HTTP",
        "Load them over HTTPS.": "Carregue por HTTPS.",
        "Third-party scripts without integrity check": "Scripts de terceiros sem verificação de integridade",
        "If that host is compromised, its code runs on this site.": "Se esse host for invadido, o código dele roda neste site.",
        "Pin the version and add integrity and crossorigin, or host the file yourself.": "Fixe a versão e adicione integrity e crossorigin, ou hospede o arquivo você mesmo.",
        "Directory listing enabled": "Listagem de diretórios ativa",
        "Visitors can browse the files on the server.": "Visitantes conseguem navegar pelos arquivos do servidor.",
        "Turn off automatic indexes.": "Desative os índices automáticos.",
        "Default server page": "Página padrão do servidor",
        "The server is reachable but no site is configured.": "O servidor está acessível, mas nenhum site foi configurado.",
        "Configure the site or close the port.": "Configure o site ou feche a porta.",
        "Software version disclosed": "Versão do software exposta",
        "Hide the version (server_tokens off, ServerTokens Prod, expose_php Off).": "Esconda a versão (server_tokens off, ServerTokens Prod, expose_php Off).",

        // FTP
        "Password without encryption": "Senha sem criptografia",
        "Encryption (AUTH TLS)": "Criptografia (AUTH TLS)",
        "Anonymous login": "Login anônimo",
        "Accepted": "Aceita",
        "Refused": "Recusado",
        "Not supported": "Não suporta",
        "Optional": "Opcional",
        "Available": "Disponível",
        "Allowed": "Permitido",
        "FTP without any encryption": "FTP sem nenhuma criptografia",
        "The server does not support TLS, so user names, passwords and files cross the network in clear text.": "O servidor não suporta TLS, então usuários, senhas e arquivos passam pela rede em texto claro.",
        "Replace FTP with SFTP, which runs over SSH on a single encrypted port.": "Troque FTP por SFTP, que roda sobre SSH em uma única porta criptografada.",
        "If FTP must stay, enable TLS and refuse unencrypted logins.": "Se o FTP precisar continuar, ative TLS e recuse logins sem criptografia.",
        "Passwords accepted in clear text": "Senhas aceitas em texto claro",
        "TLS is available but optional: a client that does not ask for it sends its password unencrypted, and an attacker on the path can suppress the upgrade.": "O TLS existe, mas é opcional: um cliente que não pede TLS envia a senha sem criptografia, e um atacante no caminho pode impedir a mudança para TLS.",
        "Meanwhile, require TLS (vsftpd: force_local_logins_ssl=YES; ProFTPD: TLSRequired on; Pure-FTPd: TLS 2).": "Enquanto isso, exija TLS (vsftpd: force_local_logins_ssl=YES; ProFTPD: TLSRequired on; Pure-FTPd: TLS 2).",
        "Legacy protocol exposed": "Protocolo antigo exposto",
        "FTP needs a range of extra open ports and its TLS support varies between clients.": "O FTP precisa de uma faixa extra de portas abertas, e o suporte a TLS varia entre os clientes.",
        "Anonymous login allowed": "Login anônimo permitido",
        "Anyone can sign in without an account.": "Qualquer pessoa entra sem ter conta.",
        "File permissions were not tested.": "As permissões dos arquivos não foram testadas.",
        "Disable it, or confirm that only public files are readable and nothing is writable.": "Desative ou confirme que só arquivos públicos podem ser lidos e que nada pode ser gravado.",
        "ProFTPD mod_copy enabled": "mod_copy do ProFTPD ativo",
        "SITE CPFR and CPTO are listed before login.": "SITE CPFR e CPTO aparecem antes do login.",
        "In versions up to 1.3.5 they let anyone copy files on the server (CVE-2015-3306); later versions had related flaws.": "Até a versão 1.3.5, eles permitem que qualquer pessoa copie arquivos no servidor (CVE-2015-3306); versões seguintes tiveram falhas parecidas.",
        "Unload mod_copy if it is not used, and update ProFTPD.": "Desative o mod_copy se não for usado e atualize o ProFTPD.",

        // Mail (SMTP/IMAP/POP3)
        "Encryption": "Criptografia",
        "Login without encryption": "Login sem criptografia",
        "Always on": "Sempre ativa",
        "Offered before encryption": "Oferecido antes da criptografia",
        "Only after encryption": "Apenas após a criptografia",
        "SMTP service without encryption": "Serviço SMTP sem criptografia",
        "IMAP service without encryption": "Serviço IMAP sem criptografia",
        "POP3 service without encryption": "Serviço POP3 sem criptografia",
        "The server offers no TLS, so messages and passwords cross the network in clear text.": "O servidor não oferece TLS, então mensagens e senhas passam pela rede em texto claro.",
        "Enable STARTTLS, or use the implicit-TLS port (SMTP 465, IMAP 993, POP3 995), and refuse login without it.": "Ative o STARTTLS, ou use a porta com TLS direto (SMTP 465, IMAP 993, POP3 995), e recuse login sem ele.",
        "Login offered before encryption": "Login oferecido antes da criptografia",
        "A login is advertised before STARTTLS runs, so a client that does not upgrade sends its password in clear text.": "O login é anunciado antes do STARTTLS, então um cliente que não ativa a criptografia envia a senha em texto claro.",
        "Advertise authentication only after STARTTLS, and require encryption for login.": "Anuncie a autenticação só depois do STARTTLS e exija criptografia para o login.",

        // Redis
        "Authentication": "Autenticação",
        "Redis reachable without authentication": "Redis acessível sem autenticação",
        "The datastore answered a command with no password, so anyone who reaches this port can read, change or delete every key, and often run commands on the host.": "O banco respondeu a um comando sem senha, então qualquer um que alcance esta porta pode ler, alterar ou apagar todas as chaves e, muitas vezes, executar comandos no servidor.",
        "Set requirepass (or ACLs), keep protected-mode on, and allow only trusted addresses by firewall.": "Defina requirepass (ou ACLs), mantenha o protected-mode ativo e libere apenas endereços confiáveis no firewall.",

        // Databases (MySQL/PostgreSQL/MongoDB/Elasticsearch)
        "MySQL without encryption in transit": "MySQL sem criptografia em trânsito",
        "PostgreSQL without encryption in transit": "PostgreSQL sem criptografia em trânsito",
        "The server does not offer TLS, so logins and query data cross the network in clear text for anyone on the path.": "O servidor não oferece TLS, então o login e os dados das consultas passam pela rede em texto claro para qualquer um no caminho.",
        "Enable TLS on the database and require encrypted connections from clients.": "Ative o TLS no banco e exija conexões criptografadas dos clientes.",
        "MongoDB reachable without authentication": "MongoDB acessível sem autenticação",
        "The server ran an administrative command with no credentials, so anyone who reaches this port can read and change every database.": "O servidor executou um comando administrativo sem credenciais, então qualquer um que alcance esta porta pode ler e alterar todos os bancos.",
        "Enable access control (security.authorization: enabled), create users, and allow only trusted addresses by firewall.": "Ative o controle de acesso (security.authorization: enabled), crie usuários e libere apenas endereços confiáveis no firewall.",
        "Elasticsearch reachable without authentication": "Elasticsearch acessível sem autenticação",
        "The cluster answered an unauthenticated request with its node and version details, so its indexes can likely be read and changed by anyone who reaches this port.": "O cluster respondeu a uma requisição sem autenticação com os detalhes do nó e da versão, então seus índices provavelmente podem ser lidos e alterados por qualquer um que alcance esta porta.",
        "Enable the security features (authentication and TLS), and allow only trusted addresses by firewall.": "Ative os recursos de segurança (autenticação e TLS) e libere apenas endereços confiáveis no firewall.",

        // Software
        "Upgrade to a supported release.": "Atualize para uma versão com suporte.",
        "Matched by version, not tested.": "Comparado pela versão, não testado.",
        "It is probably a distribution package, which may already be patched.": "Provavelmente é um pacote da distribuição, que pode já estar corrigido.",
        "Install pending system updates and check the distribution's security advisories.": "Instale as atualizações pendentes do sistema e confira os avisos de segurança da distribuição.",
    };

    const plural = (n, one, many) => `${n} ${n === "1" ? one : many}`;
    const severity = { critical: ["crítica", "críticas"], high: ["alta", "altas"], medium: ["média", "médias"], low: ["baixa", "baixas"], unknown: ["sem nota", "sem nota"] };

    const patterns = [
        [/^(\d+) (critical|high|medium|low|unknown)$/, (_, n, s) => plural(n, ...severity[s])],
        [/^([\d.]+) (critical|high|medium|low)$/, (_, n, s) => `${n} ${severity[s][0]}`],
        [/^(\d+) services? online$/, (_, n) => plural(n, "serviço online", "serviços online")],
        [/^(\d+) services? online, still scanning\.\.\.$/, (_, n) => `${plural(n, "serviço online", "serviços online")}, ainda verificando...`],
        [/^(\d+) ports? ignored: no live service$/, (_, n) => `${plural(n, "porta ignorada", "portas ignoradas")}: sem serviço no ar`],
        [/^(.+) accepts connections on these ports for every site, but nothing answered behind them\.$/, "O $1 aceita conexão nessas portas em qualquer site, mas nada respondeu por trás delas."],
        [/^Ports ([\d, ]+)$/, "Portas $1"],
        [/^Analyzing (\d+) of (\d+)\.\.\.$/, "Analisando $1 de $2..."],
        [/^Same software as port (\d+): the CVEs are listed there\.$/, "Mesmo software da porta $1: os CVEs estão listados lá."],
        [/^Port (\d+)$/, "Porta $1"],
        [/^(-?\d+) days$/, "$1 dias"],
        [/^(\S+) \((-?\d+) days\)$/, "$1 ($2 dias)"],
        [/^Policy: unknown$/, "Política: desconhecida"],
        [/^Policy: (.+)$/, "Política: $1"],
        [/^Request failed \((\d+)\)$/, "A requisição falhou ($1)"],
        [/^Searching CVEs for (.+)\.\.\.$/, "Buscando CVEs de $1..."],
        [/^Latest in branch: (.+)$/, "Última da série: $1"],
        [/^Fixed in (.+)$/, "Corrigido na $1"],
        [/^Show (\d+) more$/, "Mostrar mais $1"],
        [/^HTTP (\d+) via (\S+)$/, "HTTP $1 via $2"],
        [/^(TLS .+) were deprecated in 2021 \(RFC 8996\)\.$/, (_, v) => `${v.includes(" and ") ? `${v.replace(" and ", " e ")} foram descontinuados` : `${v} foi descontinuado`} em 2021 (RFC 8996).`],
        [/^The server agreed to use (.+)\.$/, "O servidor aceitou usar $1."],
        [/^It expired on (.+)\.$/, "Venceu em $1."],
        [/^It expires on (.+)\.$/, "Vence em $1."],
        [/^Certificate expires in (\d+) days$/, "Certificado vence em $1 dias"],
        [/^It does not cover (.+?)(\.?)$/, "Não cobre $1$2"],
        [/^(.+) is below the accepted minimum\.$/, "$1 está abaixo do mínimo aceito."],
        [/^max-age is (\d+) seconds\.$/, "O max-age é de $1 segundos."],
        [/^From (.+)\. If that host is compromised, its code runs on this site\.$/, "De $1. Se esse host for invadido, o código dele roda neste site."],
        [/^Upgrade to (.+) or later\.$/, "Atualize para a $1 ou mais recente."],
        [/^Upgrade to (.+)\.$/, "Atualize para a $1."],
        [/^(.+) is end of life$/, "$1 não tem mais suporte"],
        [/^This branch no longer receives security fixes(?: since (\S+?))?( upstream, although the Linux distribution may still maintain it)?\.$/,
            (_, since, distro) => `Esta série não recebe mais correções de segurança${since ? ` desde ${since}` : ""}${distro ? " do projeto original, mas a distribuição Linux ainda pode mantê-la" : ""}.`],
        [/^(\d+) known CVEs? for (.+)$/, (_, n, p) => `${plural(n, "CVE conhecido", "CVEs conhecidos")} em ${p}`],
        [/^(\d+) known to be exploited in the wild\.$/, (_, n) => `${plural(n, "já é explorado", "já são explorados")} em ataques reais.`],
        [/^((?:Strict-Transport-Security|Content-Security-Policy|X-Content-Type-Options|Clickjacking protection|Referrer-Policy|Permissions-Policy)(?:, |\.$))+$/,
            (m) => m.replace("Clickjacking protection", "proteção contra clickjacking")],
        [/^.+ \(no (?:Secure|HttpOnly).*\)\.$/, (m) => m.replace(/\(no (Secure|HttpOnly)/g, "(sem $1")],
    ];

    function lookup(text) {
        if (Object.hasOwn(pt, text)) return pt[text];
        for (const [re, to] of patterns) {
            if (re.test(text)) return text.replace(re, to);
        }
        return null;
    }

    let lang = "en";

    function tr(text) {
        text = String(text ?? "");
        if (lang === "en" || !text) return text;
        const whole = lookup(text);
        if (whole !== null) return whole;
        // Details may join several known sentences.
        const known = text.endsWith(".") ? lookup(text.slice(0, -1)) : null;
        if (known !== null) return `${known}.`;
        return text.split(/(?<=\.) (?=[A-Z])/).map(s => lookup(s) ?? s).join(" ");
    }

    // Elements marked with data-i18n keep their English text in the attribute.
    function apply(root) {
        root.querySelectorAll("[data-i18n]").forEach(el => {
            el.dataset.i18n ||= el.textContent.trim().replace(/\s+/g, " ");
            el.textContent = tr(el.dataset.i18n);
        });
        for (const [mark, attr] of [["data-i18n-label", "aria-label"], ["data-i18n-placeholder", "placeholder"], ["data-i18n-title", "title"]]) {
            root.querySelectorAll(`[${mark}]`).forEach(el => {
                if (!el.getAttribute(mark)) el.setAttribute(mark, el.getAttribute(attr));
                el.setAttribute(attr, tr(el.getAttribute(mark)));
            });
        }
    }

    const pageTitle = document.title;

    function setLanguage(next) {
        lang = next;
        document.documentElement.lang = next === "pt" ? "pt-BR" : "en";
        document.title = tr(pageTitle);
        document.querySelectorAll(".lang-btn").forEach(btn => {
            const active = btn.dataset.lang === next;
            btn.classList.toggle("lang-btn--active", active);
            btn.setAttribute("aria-pressed", String(active));
        });
        apply(document);
    }

    document.querySelectorAll(".lang-btn").forEach(btn => btn.addEventListener("click", () => {
        localStorage.setItem(KEY, btn.dataset.lang);
        setLanguage(btn.dataset.lang);
    }));

    const saved = localStorage.getItem(KEY);
    setLanguage(saved === "pt" || saved === "en" ? saved : /^pt\b/i.test(navigator.language) ? "pt" : "en");

    return { tr };
})();
