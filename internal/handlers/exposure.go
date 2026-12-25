package handlers

import (
	"slices"
	"strings"
)

// Services that should rarely face the internet. The risk follows the service
// that answered; the port number only decides when nothing was identified.

type exposure struct {
	Message  string
	Moderate bool // less severe than an open database or remote administration
}

const databaseExposed = "Database exposed to the internet. Restrict it by firewall."

var exposures = map[string]exposure{
	"ftp":           {"FTP is obsolete and usually sends passwords in clear text. Prefer SFTP.", true},
	"telnet":        {"Telnet is unencrypted. Replace it with SSH.", false},
	"rsh":           {"Remote shell services have no encryption. Replace them with SSH.", false},
	"rpc":           {"RPC portmapper discloses internal services and is abused for amplification.", true},
	"msrpc":         {"Windows RPC should not be reachable from the internet.", false},
	"netbios":       {"NetBIOS should not be reachable from the internet.", false},
	"smb":           {"SMB exposed to the internet is a common ransomware entry point.", false},
	"ldap":          {"LDAP without TLS exposes directory data and credentials.", true},
	"rsync":         {"rsync can expose files without a password. Restrict it by firewall.", false},
	"database":      {databaseExposed, false},
	"mqtt":          {"MQTT without TLS. Restrict access or use port 8883.", true},
	"nfs":           {"NFS should not be reachable from the internet.", false},
	"zookeeper":     {"ZooKeeper has no authentication by default.", false},
	"docker":        {"Unauthenticated Docker API gives root on the host.", false},
	"etcd":          {"etcd holds cluster secrets and should be internal.", false},
	"rdp":           {"RDP is a frequent brute-force target. Put it behind a VPN.", false},
	"vnc":           {"VNC is a frequent brute-force target. Put it behind a VPN.", false},
	"x11":           {"X11 lets others see and control the desktop. Keep it internal.", false},
	"kibana":        {"Kibana should sit behind authentication or a VPN.", true},
	"broker":        {"Message broker exposed to the internet.", true},
	"rabbitmq":      {"RabbitMQ management console exposed to the internet.", true},
	"winrm":         {"WinRM over HTTP should not be reachable from the internet.", false},
	"redis":         {"Redis is meant for trusted networks only.", false},
	"kubernetes":    {"Kubernetes API reachable from the internet. Restrict source addresses.", true},
	"kubelet":       {"The kubelet API can run commands in containers. Keep it internal.", false},
	"elasticsearch": {"Elasticsearch exposed to the internet often leaks data.", false},
	"es-transport":  {"Elasticsearch transport port should be internal.", false},
	"memcached":     {"Memcached has no authentication and is abused for amplification.", false},
	"ajp":           {"AJP is an internal link between the web server and Tomcat. Do not expose it.", false},
	"solr":          {"Solr has no authentication by default. Keep it internal.", false},
	"consul":        {"Consul has no access control by default. Keep it internal.", false},
	"ollama":        {"Ollama has no authentication: anyone can use the server's models.", false},
}

// nmap service name -> exposure.
var exposedServices = map[string]string{
	"ftp": "ftp", "telnet": "telnet", "shell": "rsh", "login": "rsh", "exec": "rsh",
	"rpcbind": "rpc", "msrpc": "msrpc", "netbios-ssn": "netbios", "microsoft-ds": "smb", "ldap": "ldap",
	"rsync": "rsync", "mysql": "database", "mariadb": "database", "postgresql": "database",
	"ms-sql-s": "database", "oracle": "database", "oracle-tns": "database",
	"mongodb": "database", "mongod": "database", "cassandra": "database", "cassandra-native": "database",
	"couchdb": "database", "mqtt": "mqtt", "nfs": "nfs", "zookeeper": "zookeeper", "docker": "docker",
	"etcd": "etcd", "ms-wbt-server": "rdp", "vnc": "vnc", "x11": "x11", "amqp": "broker", "kafka": "broker",
	"redis": "redis", "memcached": "memcached", "memcache": "memcached",
	"ajp13": "ajp", "elasticsearch": "elasticsearch",
}

// Products that nmap reports as plain HTTP.
var exposedProducts = []struct{ product, exposure string }{
	{"kibana", "kibana"}, {"elasticsearch", "elasticsearch"}, {"couchdb", "database"}, {"neo4j", "database"}, {"rabbitmq", "rabbitmq"},
	{"docker", "docker"}, {"kubernetes", "kubernetes"}, {"etcd", "etcd"}, {"solr", "solr"},
	{"consul", "consul"}, {"ollama", "ollama"},
}

var exposedPorts = map[int]string{
	21: "ftp", 23: "telnet", 111: "rpc", 135: "msrpc", 139: "netbios", 389: "ldap", 445: "smb",
	512: "rsh", 513: "rsh", 514: "rsh", 873: "rsync", 1433: "database", 1521: "database", 1883: "mqtt",
	2049: "nfs", 2181: "zookeeper", 2323: "telnet", 2375: "docker", 2379: "etcd", 3306: "database",
	3307: "database", 3389: "rdp", 5432: "database", 5433: "database", 5601: "kibana", 5672: "broker",
	5900: "vnc", 5984: "database", 5985: "winrm", 6000: "x11", 6379: "redis", 6380: "redis", 6443: "kubernetes",
	7474: "database", 8009: "ajp", 8500: "consul", 8983: "solr", 9042: "database", 9092: "broker", 9200: "elasticsearch",
	9300: "es-transport", 10250: "kubelet", 11211: "memcached", 11434: "ollama", 15672: "rabbitmq",
	27017: "database", 27018: "database",
}

// Exposed services spoken over HTTP, which nmap often reports only as "http".
var httpExposures = []string{"docker", "etcd", "kibana", "database", "winrm", "kubernetes", "consul", "solr", "elasticsearch", "kubelet", "ollama", "rabbitmq"}

// Ordinary web servers: finding one says the port is a site, whatever its number.
var webServers = []string{"nginx", "apache httpd", "openresty", "litespeed", "caddy", "iis httpd", "lighttpd"}

// serviceExposure takes the service as nmap prints it: "ssl/" marks TLS and a
// trailing "?" a guess made from the port number alone.
func serviceExposure(port int, service, product string) (exposure, bool) {
	service, product = strings.ToLower(service), strings.ToLower(product)
	guessed := service == "" || service == "unknown" || strings.HasSuffix(service, "?")
	_, plain, tunneled := strings.Cut(service, "/")
	if !tunneled {
		plain = service
	}
	byPort, sensitive := exposures[exposedPorts[port]]

	switch {
	case plain == "tcpwrapped":
		return exposure{}, false // it refused us, so access is already limited
	case guessed || plain == "unknown":
		return byPort, sensitive
	}
	if strings.HasPrefix(product, "samba") {
		return exposures["smb"], true
	}
	if key, ok := exposedServices[plain]; ok {
		if tunneled && (key == "ldap" || key == "mqtt") {
			return exposure{}, false // the concern is the missing TLS
		}
		return exposures[key], true
	}
	if !strings.HasPrefix(plain, "http") {
		return exposure{}, false // identified as something else
	}
	for _, p := range exposedProducts {
		if strings.Contains(product, p.product) {
			return exposures[p.exposure], true
		}
	}
	if slices.ContainsFunc(webServers, func(s string) bool { return strings.Contains(product, s) }) {
		return exposure{}, false
	}
	if !slices.Contains(httpExposures, exposedPorts[port]) {
		return exposure{}, false
	}
	return byPort, sensitive
}

func exposureFindings(port int, service, product string) []Finding {
	e, ok := serviceExposure(port, service, product)
	if !ok {
		return nil
	}
	sev := "high"
	if e.Moderate {
		sev = "medium"
	}
	return []Finding{observed(sev, "Sensitive service reachable from the internet", e.Message,
		"Allow only trusted source addresses, or move it behind a VPN.")}
}
