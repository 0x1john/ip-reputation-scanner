/* hunts.js – threat-hunting library: behaviour hunts mapped to MITRE ATT&CK, plus the builders for CVE, threat-actor, report and
 * AI hunts. Same file for the page (window.HUNTS) and the server (require('./hunts')).
 *
 * A hunt is data: legs (see kql.js) + why it matters + usual false positives + `tags` (words in a report that make it worth running now).
 * Any selection of hunts becomes ONE query through KQL.assemble(). Every query is checked with Microsoft's KQL parser and run against
 * sample logs in /test. */
(function (root, make) {
  if (typeof module === 'object' && module.exports) module.exports = make(require('./kql')); else root.HUNTS = make(root.KQL);
})(typeof self !== 'undefined' ? self : this, function (KQL) {
'use strict';
const { K, L, LETS, BLOCKED, list, wrapList, uniq, assemble, iocParts, iocLegs, iocLets, iocPlan, q } = KQL;

// ═════════════════════════════ shared definitions (a leg names the ones it needs)
const WEB_PROCS = ['w3wp.exe', 'httpd.exe', 'nginx.exe', 'php-cgi.exe', 'tomcat8.exe', 'tomcat9.exe', 'tomcat10.exe', 'java.exe', 'node.exe', 'UMWorkerProcess.exe', 'httpd', 'nginx', 'apache2', 'php-fpm', 'java', 'node'];
const LLM_APIS = ['api.openai.com', 'api.anthropic.com', 'generativelanguage.googleapis.com', 'api.deepseek.com', 'openrouter.ai', 'api.mistral.ai', 'api.groq.com', 'api.together.xyz', 'api-inference.huggingface.co', 'router.huggingface.co', 'api.x.ai', 'api.cohere.ai', 'api.cohere.com', 'api.perplexity.ai', 'api.fireworks.ai', 'openai.azure.com', 'cognitiveservices.azure.com', 'dashscope.aliyuncs.com'];
const RMM = ['anydesk.exe', 'teamviewer.exe', 'teamviewer_service.exe', 'screenconnect.clientservice.exe', 'screenconnect.windowsclient.exe', 'connectwisecontrol.client.exe', 'ateraagent.exe', 'srmanager.exe', 'strwinclt.exe', 'splashtopsos.exe', 'client32.exe', 'rustdesk.exe', 'tacticalrmm.exe', 'meshagent.exe', 'supremo.exe', 'supremosystem.exe', 'ultraviewer_desktop.exe', 'ultraviewer_service.exe', 'dwagent.exe', 'dwagsvc.exe', 'fleetdeck_agent.exe', 'fleetdeck_agent_svc.exe', 'action1_agent.exe', 'action1_remote.exe', 'pdq-connect-agent.exe', 'level-windows-amd64.exe', 'simpleservice.exe', 'remote access.exe', 'lmi_rescue.exe', 'logmein.exe', 'zaservice.exe', 'za_access.exe', 'remoting_host.exe', 'hoptodesk.exe', 'aeroadmin.exe', 'aa_v3.exe', 'rutserv.exe', 'rutview.exe', 'basupsrvc.exe', 'syncro.service.exe', 'kabuto.app.runner.exe', 'ninjarmmagent.exe', 'ltsvc.exe', 'bomgar-scc.exe', 'quickassist.exe'];
Object.assign(LETS, {
  browsers: `let browsers = ${list(['chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe', 'vivaldi.exe', 'iexplore.exe', 'msedgewebview2.exe', 'chrome', 'firefox', 'msedge', 'Safari'])};`,
  mgmt: `let mgmt = ${list(['SenseIR.exe', 'MsSense.exe', 'AgentExecutor.exe', 'IntuneManagementExtension.exe', 'Microsoft.Management.Services.IntuneWindowsAgent.exe', 'CcmExec.exe', 'gc_worker.exe', 'MonitoringHost.exe', 'HealthService.exe', 'TiWorker.exe'])};   // management agents`,
  webProcs: `let webProcs = ${list(WEB_PROCS)};`,
  rmmTools: `let rmmTools = ${wrapList(RMM)};`,
  runWords: K`let runWords = @"(?i)(https?:|ftp:|\\\\\d+\.\d+\.\d+\.\d+|\\\\[\w.-]+@(ssl|\d+)|davwwwroot|frombase64|download(string|file|data)|invoke-(webrequest|restmethod|expression)|start-bitstransfer|\b(iwr|irm|iex)\b|\s-e(c|n|nc|nco\w*)?\s+[""']?[A-Za-z0-9+/=]{40})";   // download, decode or hidden-run words`,
  sigHosts: `let sigHosts = ${list(['microsoft.com', 'windowsupdate.com', 'windows.net', 'azure.com', 'visualstudio.com', 'nuget.org', 'digicert.com', 'verisign.com', 'globalsign.com', 'sectigo.com', 'usertrust.com', 'entrust.net', 'lencr.org', 'pki.goog', 'amazontrust.com'])};   // updates and certificate checks`,
  llmApis: `let llmApis = ${wrapList(LLM_APIS)};`,
  agentProcs: `let agentProcs = ${wrapList(['claude', 'codex', 'gemini', 'cursor', 'windsurf', 'copilot', 'ollama', 'modelcontextprotocol', 'mcp-server', 'mcp_server', 'langchain', 'autogen', 'crewai', 'openclaw', 'aider', 'cline'])};`,
  piWords: K`let piWords = @"(?i)((ignore|disregard|forget)(\+|%20|\s|_)+(all(\+|%20|\s|_)+)?(the(\+|%20|\s|_)+)?(previous|prior|above|earlier)(\+|%20|\s|_)+(instructions?|prompts?|rules)|(reveal|print|show|repeat)(\+|%20|\s|_)+(your|the)(\+|%20|\s|_)+system(\+|%20|\s|_)+prompt|developer(\+|%20|\s|_)+mode(\+|%20|\s|_)+enabled|you(\+|%20|\s|_)+are(\+|%20|\s|_)+now(\+|%20|\s|_)+(DAN\b|an?(\+|%20|\s|_)+unrestricted))";   // prompt injection`,
  dropSites: `let dropSites = ${wrapList(['mega.nz', 'mega.co.nz', 'mega.io', 'gofile.io', 'transfer.sh', 'temp.sh', 'file.io', 'catbox.moe', 'pixeldrain.com', 'put.io', 'pcloud.com', 'easyupload.io', 'bashupload.com', 'filebin.net', 'ufile.io', 'wormhole.app', 'sendspace.com', 'qaz.im', 'bublup.com', 'anonfiles.com', 'wasabisys.com', 'backblazeb2.com'])};`,
  recovery: K`let recovery = @"(?i)(vssadmin(\.exe)?""?\s+(delete\s+shadows|resize\s+shadowstorage)|wmic.*shadowcopy.*delete|win32_shadowcopy.*(delete|remove)|bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|wbadmin(\.exe)?""?\s+delete\s+(catalog|systemstatebackup|backup)|fsutil(\.exe)?""?\s+usn\s+deletejournal|cipher(\.exe)?""?\s+/w|esxcli.*vm\s+process\s+kill|vim-cmd\s+vmsvc/power\.off)";`,
  urlHint: K`let urlHint = @"(?i)(%|\.\.|\$\{|<|;|\||select|sleep|jndi|eval|exec|cmd|command|passwd|shell|script|win\.ini)";   // quick filter before the full check`,
  fileHint: K`let fileHint = @"(?i)(/web\.config$|/appsettings(\.\w+)?\.json$|/trace\.axd$|/elmah\.axd|/\.git/(config|HEAD|index)|/\.svn/entries|/\.env(\.\w+)?$|/\.aws/credentials|/id_rsa|\.(bak|old|orig|swp|sql|mdf|bacpac|pfx|pem|key)$|/(backup|www|site|db|web|wwwroot)[\w.-]*\.(zip|7z|rar|tar|gz)$|/bin/[^/]+\.dll$|/phpinfo\.php$|/server-status$)";`,
  tiNow: K`let tiNow = materialize(union isfuzzy=true (datatable(ObservableKey:string, Ioc:string, Threat:string)[]),
  (ThreatIntelIndicators | where TimeGenerated > ago(14d) | summarize arg_max(TimeGenerated, *) by Id
   | where IsActive == true and Revoked == false and IsDeleted == false and (isnull(ValidUntil) or ValidUntil > now()) and Confidence >= 50
   | project ObservableKey, Ioc = tolower(trim(" ", ObservableValue)), Threat = strcat(tostring(Data.name), " (confidence ", Confidence, ")")));
let tiIPs = tiNow | where ObservableKey has "ipv4" | summarize Threat = take_any(Threat) by Ioc;
let tiHosts = tiNow | where ObservableKey has_any ("domain", "url") | extend Ioc = iff(ObservableKey has "url", tostring(parse_url(Ioc).Host), Ioc) | where isnotempty(Ioc) | summarize Threat = take_any(Threat) by Ioc;
let tiHashes = tiNow | where ObservableKey has "file" | summarize Threat = take_any(Threat) by Ioc;`,
  torExits: K`let torExits = materialize(externaldata(Ip:string) ["https://check.torproject.org/torbulkexitlist"] with (format="txt") | where Ip matches regex @"^\d");   // live list from the Tor Project`,
  badDrivers: K`let badDrivers = materialize(externaldata(Hash:string) ["https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/detections/hashes/samples_vulnerable.sha256", "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/detections/hashes/samples_malicious.sha256"] with (format="txt") | where strlen(Hash) == 64);   // live list from loldrivers.io`,
});
const AGG = 'TimeGenerated = min(TimeGenerated), Until = max(TimeGenerated), N = count()';
const SPAN = 'TimeGenerated = min(TimeGenerated), Until = max(TimeGenerated)';
const HOUR = 'Slot = bin(TimeGenerated, 1h)';
/** Rows from the two weeks before the lookback: the baseline of "never seen before" hunts. */
const BEFORE = 'TimeGenerated between (ago(lookback + 14d) .. ago(lookback))';
/** One FortiGate field out of AdditionalExtensions: native CEF (FTNTFGTattack=X cs1=…) or FortiAnalyzer (attack=X;…). */
const fg = f => K`extract(@"(?i)(?:^|[;| ]|FTNTFGT)${f}=""?([^"";|]*?)(?:""|;|\||\s\w+=|$)", 1, AdditionalExtensions)`;
/** FortiGate log IDs in both spellings: 32001 and 0100032001. */
const fgIds = (prefix, ...ids) => `DeviceVendor has "Fortinet" and DeviceEventClassID in (${ids.flatMap(i => [i, prefix + '0' + i]).map(q).join(', ')})`;
const FG_UI = K`coalesce(iff(SourceIP in ("0.0.0.0", "127.0.0.1"), "", SourceIP), extract(@"\((\d{1,3}(?:\.\d{1,3}){3})\)", 1, strcat(SourceProcessName, " ", AdditionalExtensions, " ", Message)))`;
const ALLOWED = '("accept", "close", "pass", "allow", "allowed", "client-rst", "server-rst", "timeout")';

const HUNTS = [];
const H = (id, group, name, tactic, why, fp, tags, legs) => HUNTS.push({ id, group, name, tactic, why, fp, tags, legs });

// ═════════════════════════════ IDENTITY
const spray = (t, more) => L(t, `Password spray from one address${more}`, 'T1110.003', '=iff(Valid > 0, 1, 2)', K`
| where ResultType in ("0", "50126", "50053", "50055", "50072", "50074", "50076", "50079", "53003")
| extend Bad = ResultType in ("50126", "50053")
| summarize ${AGG}, Failed = dcountif(UserPrincipalName, Bad), Users = dcount(UserPrincipalName), Valid = dcountif(UserPrincipalName, not(Bad)), Names = make_set_if(UserPrincipalName, not(Bad), 10),
    Apps = make_set(AppDisplayName, 3), UA = take_any(UserAgent), Country = take_any(Location) by IPAddress, ${HOUR}
| where Failed >= 10 and Failed * 2 > Users`, { agg: true, acct: 'iff(Valid == 1, tostring(Names[0]), "")', ind: 'Country', info: K`strcat(Failed, " accounts failed, password was right for ", Valid, ": ", strcat_array(Names, ", "), " | ", strcat_array(Apps, ", "), " | ", UA)` });
H('spray', 'Identity', 'Password spray', 'Credential Access', 'One address (or one network) tries a few passwords on many accounts. A right password that still needs MFA is already a stolen password.',
  'A shared office or proxy address where many people mistype on the same morning.', /password[- ]spray|credential[- ]stuffing|brute[- ]?forc/i, [
  spray('SigninLogs', ''), spray('AADNonInteractiveUserSignInLogs', ' (background sign-ins)'),
  L('SigninLogs', 'Password spray spread over many addresses', 'T1110.003', '=iff(Valid > 0, 1, 2)', K`
| where ResultType in ("0", "50126", "50053", "50055", "50072", "50074", "50076", "50079", "53003") and isnotempty(UserAgent)
| extend Bad = ResultType in ("50126", "50053")
| summarize ${AGG}, Failed = dcountif(UserPrincipalName, Bad), Users = dcount(UserPrincipalName), IPs = dcount(IPAddress), Valid = dcountif(UserPrincipalName, not(Bad)),
    Names = make_set_if(UserPrincipalName, not(Bad), 10), IPAddress = take_any(IPAddress) by AutonomousSystemNumber, UserAgent, Slot = bin(TimeGenerated, 1d)
| where Failed >= 20 and IPs >= 10 and Failed * 2 > Users`, { agg: true, acct: 'iff(Valid == 1, tostring(Names[0]), "")', ind: 'strcat("AS", AutonomousSystemNumber)', info: K`strcat(Failed, " accounts failed from ", IPs, " addresses, password was right for ", Valid, ": ", strcat_array(Names, ", "), " | ", UserAgent)` }),
]);
H('mfa-fatigue', 'Identity', 'MFA fatigue', 'Credential Access', 'The attacker already has the password and keeps sending prompts until the user taps Approve.', 'A user whose phone is broken or offline.',
  /MFA (?:fatigue|bombing|push)|push (?:bombing|spam)|prompt bombing/i, [
  L('SigninLogs', 'Many MFA prompts refused', 'T1621', '=iff(OkAt > LastNo, 1, 2)', K`
| extend Denied = ResultType == "500121" or AuthenticationDetails has "MFA denied", Ok = ResultType == "0" and AuthenticationDetails has_any ("MFA successfully completed", "MFA completed in Azure AD")
| where Denied or Ok
| summarize ${SPAN}, N = countif(Denied), LastNo = maxif(TimeGenerated, Denied), OkAt = maxif(TimeGenerated, Ok), IPAddress = take_anyif(IPAddress, Denied), Country = take_anyif(Location, Denied), Apps = make_set(AppDisplayName, 3) by UserPrincipalName, ${HOUR}
| where N >= 5`, { agg: true, ind: 'Country', info: K`strcat(N, " prompts refused or timed out", iff(OkAt > LastNo, strcat(", then APPROVED at ", OkAt), ""), " | ", strcat_array(Apps, ", "))` }),
]);
H('device-code', 'Identity', 'Device-code phishing', 'Initial Access', 'The victim types a code on the real Microsoft page and the attacker receives the token. MFA does not stop it.', 'Meeting-room devices, Azure CLI and other tools that sign in with a code.',
  /device[- ]code/i, [
  L('SigninLogs', 'Sign-in with a device code', 'T1528', '=iff(AppId == "29d9ed98-a469-4536-ade2-f981bc1d605e", 1, 2)', K`| where AuthenticationProtocol =~ "deviceCode" and ResultType == "0"`),
  L('UrlClickEvents', 'User opened the device-code page from a message', 'T1566.002', 2, K`| where Url has_any ("microsoft.com/devicelogin", "aka.ms/devicelogin", "oauth2/deviceauth", "login.microsoft.com/device") or UrlChain has_any ("microsoft.com/devicelogin", "oauth2/deviceauth")`),
]);
H('stolen-session', 'Identity', 'Stolen session (token replay)', 'Credential Access', 'After AiTM phishing or an infostealer, the same browser session appears from two countries or two operating systems.', 'People switching a VPN on and off.',
  /AiTM|adversary[- ]in[- ]the[- ]middle|session (?:token|cookie|hijack)|token theft|stolen (?:cookies|tokens)|evilginx|infostealer|cookie theft/i, [
  L('SigninLogs', 'One session used from two countries within an hour', 'T1550.004', '=iff(array_length(OSs) > 1, 1, 2)', K`
| project TimeGenerated, UserPrincipalName, SessionId, IPAddress, Location, UserAgent, AppDisplayName, ResultType
| union isfuzzy=true (AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(lookback) | project TimeGenerated, UserPrincipalName, SessionId, IPAddress, Location, UserAgent, AppDisplayName, ResultType)
| where ResultType == "0" and isnotempty(SessionId) and isnotempty(Location)
| extend OS = case(UserAgent has "Windows", "Windows", UserAgent has_any ("iPhone", "iPad"), "iOS", UserAgent has "Android", "Android", UserAgent has "Mac OS", "macOS", UserAgent has "Linux", "Linux", "")
| summarize ${AGG}, Countries = make_set(Location, 5), IPs = make_set(IPAddress, 5), OSs = make_set_if(OS, isnotempty(OS), 5), Apps = make_set(AppDisplayName, 5), IPAddress = take_any(IPAddress) by UserPrincipalName, SessionId, ${HOUR}
| where array_length(Countries) > 1`, { agg: true, also: ['AADNonInteractiveUserSignInLogs'], ind: 'strcat_array(Countries, " + ")', info: K`strcat("addresses ", strcat_array(IPs, ", "), " | ", strcat_array(OSs, " + "), " | ", strcat_array(Apps, ", "))` }),
]);
H('risky-signin', 'Identity', 'Risky sign-in that succeeded', 'Initial Access', 'Entra ID itself rated the sign-in as risky and it was still allowed in.', 'Travel, a new phone, or an anonymising VPN used on purpose.',
  /account takeover|compromised (?:account|credential)s?|identity attack|anonymous (?:IP|proxy)/i, [
  L('SigninLogs', 'Risky sign-in allowed', 'T1078.004', '=iff(RiskLevelDuringSignIn == "high" or RiskEventTypes_V2 has_any ("anomalousToken", "attackerinTheMiddle", "maliciousIPAddress", "leakedCredentials", "passwordSpray"), 1, 2)', K`
| where ResultType == "0" and RiskLevelDuringSignIn in ("medium", "high") and RiskState !in ("remediated", "dismissed", "confirmedSafe")`, { ind: 'RiskLevelDuringSignIn', info: K`strcat(AppDisplayName, " | ", RiskEventTypes_V2, " | ", Location, " | ", UserAgent)` }),
]);
H('new-country', 'Identity', 'First sign-in from a new country', 'Initial Access', 'A user with a normal history signs in from a country never seen for them in the two weeks before.', 'Business travel.',
  /stolen credentials|valid accounts|credential theft/i, [
  L('SigninLogs', 'First sign-in from a new country', 'T1078.004', '=iff(AuthenticationRequirement == "singleFactorAuthentication", 2, 3)', K`
| where ResultType == "0" and isnotempty(Location)
| join kind=leftanti (SigninLogs | where ${BEFORE} | where ResultType == "0" | distinct UserPrincipalName, Location) on UserPrincipalName, Location
| join kind=leftsemi (SigninLogs | where ${BEFORE} | where ResultType == "0" | distinct UserPrincipalName) on UserPrincipalName`, { hunt: true, ind: 'Location', info: K`strcat(AppDisplayName, " | ", AuthenticationRequirement, " | ", UserAgent)` }),
]);
H('legacy-auth', 'Identity', 'Legacy authentication', 'Initial Access', 'IMAP, POP and SMTP sign-ins cannot ask for MFA, so a stolen password is enough.', 'Printers and old applications that send mail.',
  /legacy auth|basic auth(?:entication)?|SMTP AUTH|\bROPC\b/i, [
  L('SigninLogs', 'Successful legacy sign-in (no MFA possible)', 'T1078.004', 3, K`| where ResultType == "0" and ClientAppUsed in~ ("IMAP4", "POP3", "Authenticated SMTP", "Exchange ActiveSync", "Exchange Web Services", "MAPI Over HTTP", "Outlook Anywhere (RPC over HTTP)", "Exchange Online PowerShell", "Other clients")`, { ind: 'ClientAppUsed' }),
]);
H('tor', 'Identity', 'Tor network', 'Command and Control', 'Sign-ins and requests from Tor exit nodes. The list is read live from the Tor Project.', 'Privacy-minded users; rare in a company.',
  /\bTor\b (?:exit|network|browser)|anonymi[sz](?:er|ing)|dark ?web/i, [
  L('SigninLogs', 'Entra sign-in from a Tor exit node', 'T1090.003', '=iff(ResultType == "0", 1, 3)', '| where IPAddress in (torExits)', { need: ['torExits'] }),
  L('AADNonInteractiveUserSignInLogs', 'Entra background sign-in from a Tor exit node', 'T1090.003', '=iff(ResultType == "0", 1, 3)', '| where IPAddress in (torExits)', { need: ['torExits'] }),
  L('OfficeActivity', 'Microsoft 365 activity from a Tor exit node', 'T1090.003', 1, K`| extend Ip = extract(@"(\d{1,3}(?:\.\d{1,3}){3})", 1, ClientIP) | where Ip in (torExits)`, { need: ['torExits'], ip: 'Ip' }),
  L('DeviceNetworkEvents', 'Endpoint connected to a Tor node', 'T1090.003', 2, '| where RemoteIP in (torExits) and ActionType == "ConnectionSuccess" and InitiatingProcessFileName !in~ (browsers)', { need: ['torExits', 'browsers'] }),
]);
H('oauth-consent', 'Identity', 'Risky app consent', 'Persistence', 'A malicious app that was granted mail or file access keeps it after a password reset.', 'A business app approved by IT.',
  /\bOAuth\b|consent phishing|illicit consent|malicious app(?:lication)?s?\b/i, [
  L('AuditLogs', 'App was granted access', 'T1528', '=iff(T has_any ("Mail.ReadWrite", "Mail.Read", "Mail.Send", "MailboxSettings.ReadWrite", "Files.Read.All", "Files.ReadWrite.All", "Sites.ReadWrite.All", "Sites.FullControl.All", "full_access_as_app", "EWS.AccessAsUser.All", "Exchange.ManageAsApp", "Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All"), 1, 3)', K`
| where OperationName in~ ("Consent to application", "Add delegated permission grant", "Add app role assignment to service principal") and Result =~ "success"
| extend T = tostring(TargetResources)`, { ind: 'coalesce(tostring(TargetResources[0].displayName), OperationName)', info: K`strcat(OperationName, " | ", extract(@"(?i)scope:\s*([^\],""]+)", 1, T), " | ", substring(T, 0, 250))` }),
]);
H('app-credential', 'Identity', 'New secret on an application', 'Persistence', 'Attackers add their own secret or certificate to an existing app and sign in as that app, with no user and no MFA.', 'Planned secret renewals.',
  /service principal|app(?:lication)? registration|client secret|workload identit|OAuth app/i, [
  L('AuditLogs', 'Secret or certificate added to an app', 'T1098.001', 2, K`| where (OperationName has "secrets management" or OperationName has "service principal credentials") and Result =~ "success"`, { ind: 'coalesce(tostring(TargetResources[0].displayName), OperationName)' }),
  L('AADServicePrincipalSignInLogs', 'App signed in from a new country', 'T1078.004', 2, K`
| where ResultType == "0" and isnotempty(Location)
| join kind=leftanti (AADServicePrincipalSignInLogs | where ${BEFORE} | where ResultType == "0" | distinct ServicePrincipalId, Location) on ServicePrincipalId, Location
| join kind=leftsemi (AADServicePrincipalSignInLogs | where ${BEFORE} | where ResultType == "0" | distinct ServicePrincipalId) on ServicePrincipalId`, { hunt: true, ind: 'Location' }),
]);
H('privileged-role', 'Identity', 'Admin role granted', 'Privilege Escalation', 'New Global Admins (or similar) outside the normal process are the fastest way to own a tenant.', 'Approved joiners and PIM changes.',
  /global admin|privileged role|privilege escalation.{0,40}(?:entra|azure|tenant)|cloud takeover/i, [
  L('AuditLogs', 'Admin role granted', 'T1098.003', '=iff(OperationName has "outside of PIM" or T has_any ("Global Administrator", "Company Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator", "Hybrid Identity Administrator", "Application Administrator", "Conditional Access Administrator", "Security Administrator"), 1, 2)', K`
| where OperationName has "member to role" and OperationName !has "requested" and OperationName !has "PIM activation" and Result =~ "success"
| extend T = tostring(TargetResources) | extend Role = extract(@"Role\.DisplayName[^\]]*?newValue[\\"":\s]+([^\\""]+)", 1, T)`, { ind: 'coalesce(Role, OperationName)', info: K`strcat(OperationName, " > ", coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName)), " | ", Role)` }),
]);
H('policy-change', 'Identity', 'Conditional Access or federation changed', 'Persistence', 'Attackers switch off the rule that blocks them, or add a federated domain so they can sign in as anyone.', 'Planned policy work.',
  /conditional access|federat(?:ed|ion)|golden saml|domain trust|tenant (?:takeover|compromise)/i, [
  L('AuditLogs', 'Conditional Access, MFA or federation changed', '=case(OperationName has "conditional access" or OperationName has "named location", "T1556.009", OperationName has "Strong Authentication", "T1556.006", "T1484.002")', '=iff(OperationName has_any ("federation", "domain authentication", "Strong Authentication", "Delete conditional"), 1, 2)', K`
| where OperationName in~ ("Update conditional access policy", "Delete conditional access policy", "Update named location", "Delete named location", "Set domain authentication", "Set federation settings on domain", "Add unverified domain", "Add verified domain", "Disable Strong Authentication", "Disable Desktop Sso")
| where Result =~ "success"`),
]);
H('mfa-method', 'Identity', 'New MFA method from an unknown address', 'Persistence', 'Right after a takeover the attacker registers their own phone or authenticator.', 'New staff, a new phone, working from a new place.',
  /MFA (?:registration|method|bypass)|authenticator app|register(?:ed|ing)? (?:a )?(?:new )?(?:MFA|device)|SIM[- ]swap/i, [
  L('AuditLogs', 'MFA method added from an address the user never used', 'T1556.006', 2, K`
| where OperationName in~ ("User registered security info", "User changed default security info", "User registered all required security info") and Result =~ "success"
| extend Upn = tolower(tostring(InitiatedBy.user.userPrincipalName)), Ip = tostring(InitiatedBy.user.ipAddress) | where isnotempty(Upn) and isnotempty(Ip)
| join kind=leftanti (SigninLogs | where ${BEFORE} | where ResultType == "0" | distinct Upn = tolower(UserPrincipalName), Ip = IPAddress) on Upn, Ip`, { also: ['SigninLogs'], hunt: true, acct: 'Upn', ip: 'Ip', info: K`strcat(OperationName, " | ", ResultDescription)` }),
  L('AuditLogs', 'Admin added or removed an MFA method', 'T1556.006', 3, K`| where OperationName in~ ("Admin registered security info", "Admin deleted security info", "Admin updated security info") and Result =~ "success"`, { ind: 'coalesce(tostring(TargetResources[0].userPrincipalName), OperationName)' }),
]);
H('mailbox-rules', 'Identity', 'Mailbox rule that hides or forwards mail', 'Collection', 'In invoice fraud the attacker hides replies or forwards mail outside.', 'Users who file newsletters; the rule name and target folder tell the difference.',
  /business e-?mail compromise|\bBEC\b|inbox rule|mail(?:box)? forward|invoice fraud/i, [
  L('OfficeActivity', '=strcat("Mailbox rule ", What)', '=iff(What has "forwards", "T1114.003", "T1564.008")', '=iff(What == "deletes mail" and not(Money), 3, iff(What == "deletes mail", 2, 1))', K`
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "New-TransportRule", "Set-TransportRule")
| extend P = coalesce(Parameters, tostring(OperationProperties))
| extend Money = P has_any ("invoice", "payment", "bank", "wire", "remittance", "payroll", "password", "phish", "phishing", "hacked", "helpdesk", "security"),
    What = case(
      P matches regex @"(?i)""(ForwardTo|RedirectTo|ForwardAsAttachmentTo|BlindCopyTo|RedirectMessageTo|ForwardingSmtpAddress|ForwardingAddress)"",\s*""Value"":\s*""[^""]{3,}" or (Operation =~ "UpdateInboxRules" and P has_any ("Forward", "Redirect", "ForwardAsAttachment")), "forwards mail",
      P matches regex @"(?i)""(MoveToFolder|DestFolder)"",\s*""Value"":\s*""[^""]*(rss|conversation history|sync issues|archive|junk|notes|deleted)", "hides mail in a folder nobody opens",
      Operation in~ ("New-InboxRule", "Set-InboxRule") and P matches regex @"""Name"",\s*""Value"":\s*""[^A-Za-z0-9""]{0,4}""", "has no real name",
      P matches regex @"(?i)""DeleteMessage"",\s*""Value"":\s*""True", "deletes mail", "")
| where isnotempty(What)`, { ind: 'Operation', info: K`strcat(Operation, " ", OfficeObjectId, " | ", P)` }),
]);
H('mailbox-access', 'Identity', 'Someone got access to another mailbox', 'Persistence', 'Full Access or Send As on a mailbox lets an attacker read and answer for that person.', 'Shared mailboxes set up by IT.',
  /mailbox (?:permission|delegat|access)|exchange (?:admin|online) compromise/i, [
  L('OfficeActivity', 'Mailbox permission granted', 'T1098.002', 2, K`| where Operation in~ ("Add-MailboxPermission", "Add-RecipientPermission", "Add-MailboxFolderPermission") and UserId !startswith "NT AUTHORITY" and UserId !has "Microsoft.Exchange"
| where Parameters has_any ("FullAccess", "SendAs", "Owner", "Editor", "Reviewer")`, { info: K`strcat(Operation, " ", OfficeObjectId, " | ", Parameters)` }),
]);
H('mass-download', 'Identity', 'Mass download from SharePoint or OneDrive', 'Collection', 'Data theft before extortion, or by someone who is leaving.', 'Migrations and backup tools.',
  /data (?:theft|exfiltration|extortion)|insider|SharePoint.{0,40}(?:download|exfil|steal|stole)|OneDrive/i, [
  L('OfficeActivity', 'Hundreds of files downloaded in an hour', 'T1213.002', '=iff(Files >= 1000, 1, 2)', K`
| where Operation == "FileDownloaded"
| summarize ${AGG}, Files = dcount(OfficeObjectId), Sites = make_set(Site_Url, 5), Agent = take_any(UserAgent) by UserId, ClientIP, ${HOUR}
| where Files >= 300`, { agg: true, ind: '"FileDownloaded"', info: K`strcat(Files, " files | ", strcat_array(Sites, ", "), " | ", Agent)` }),
]);
H('azure-control', 'Cloud', 'Dangerous Azure action', 'Execution', 'Run Command, access elevation, deleted logs or backups: the cloud version of hands-on-keyboard.', 'Platform team and deployment pipelines.',
  /azure (?:attack|tenant|resource|vm)|cloud (?:ransomware|attack|control plane)|run ?command|Storm-0501/i, [
  L('AzureActivity', '=strcat("Azure: ", What)', '=case(What has "Run Command" or What has "extension", "T1651", What has "access" or What has "role", "T1098.003", What has "log", "T1685.002", What has "backup" or What has "snapshot", "T1490", "T1537")', '=iff(What in ("role assigned", "VM extension installed", "Key Vault access changed", "disk export link created"), 2, 1)', K`
| where ActivityStatusValue in~ ("Success", "Succeeded", "Accept", "Accepted")
| extend Op = tolower(OperationNameValue)
| extend What = case(Op endswith "/runcommand/action" or Op endswith "/runcommands/write", "Run Command on a VM", Op == "microsoft.authorization/elevateaccess/action", "access elevated to all subscriptions",
    Op == "microsoft.authorization/roleassignments/write", "role assigned", Op endswith "virtualmachines/extensions/write", "VM extension installed", Op == "microsoft.insights/diagnosticsettings/delete", "diagnostic log setting deleted",
    Op startswith "microsoft.recoveryservices/" and Op endswith "/delete", "backup deleted", Op == "microsoft.compute/snapshots/delete", "snapshot deleted", Op endswith "vaults/accesspolicies/write", "Key Vault access changed", Op endswith "begingetaccess/action", "disk export link created", "")
| where isnotempty(What)`, { ind: 'What' }),
]);

// ═════════════════════════════ E-MAIL AND TEAMS
H('clicked-phish', 'E-mail and Teams', 'User clicked a malicious link', 'Initial Access', 'The one mail alert that always needs a follow-up: somebody clicked and was not stopped.', 'Phishing-simulation campaigns.',
  /phish|malicious (?:link|e-?mail)|credential harvest|smishing/i, [
  L('UrlClickEvents', 'Clicked a link rated phishing or malware', 'T1204.001', 1, K`| where ThreatTypes has_any ("Phish", "Malware") and (ActionType in ("ClickAllowed", "UrlErrorPage", "UrlScanInProgress") or IsClickedThrough == true)`),
  L('EmailEvents', 'Malicious e-mail still in the inbox', 'T1566', 1, K`| where ThreatTypes has_any ("Phish", "Malware") and EmailDirection == "Inbound" and LatestDeliveryLocation has "Inbox"`, { info: K`strcat(SenderFromAddress, " | ", Subject, " | ", ThreatTypes, " | ", DetectionMethods)` }),
]);
H('risky-attachment', 'E-mail and Teams', 'Attachment type used by malware', 'Initial Access', 'Disk images, scripts, shortcuts, RDP and SVG files get past the usual Office filters.', 'Suppliers who send .html invoices.',
  /attachment|\.(?:iso|img|lnk|hta|svg|one|rdp|js|vbs|xll)\b file|spear-?phish|HTML smuggling|\bSVG\b/i, [
  L('EmailAttachmentInfo', '=strcat("Risky attachment (.", Ext, ")")', 'T1566.001', '=case(Ext in ("html", "htm", "shtml", "svg"), 3, Ext in ("rdp", "lnk", "hta", "js", "jse", "vbs", "vbe", "wsf", "scr", "xll", "library-ms", "one"), 1, 2)', K`
| extend Ext = tolower(extract(@"\.([A-Za-z0-9-]{2,12})$", 1, FileName))
| where Ext in ("iso", "img", "vhd", "vhdx", "one", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "scr", "cmd", "bat", "ps1", "svg", "html", "htm", "shtml", "xll", "ace", "jar", "library-ms", "msix", "appinstaller", "rdp", "url")
| where tolower(tostring(split(SenderFromAddress, "@")[1])) != tolower(tostring(split(RecipientEmailAddress, "@")[1]))
| join kind=leftsemi (EmailEvents | where TimeGenerated > ago(lookback) | where EmailDirection == "Inbound" and DeliveryAction == "Delivered" | distinct NetworkMessageId) on NetworkMessageId`, { also: ['EmailEvents'], acct: 'RecipientEmailAddress', ind: 'FileName', info: K`strcat(SenderFromAddress, " | ", FileName, " | ", SHA256)` }),
]);
H('email-bomb', 'E-mail and Teams', 'E-mail bombing', 'Impact', 'Hundreds of newsletters in an hour bury a real warning, or prepare a fake help-desk call.', 'A shared mailbox that was added to many lists.',
  /e-?mail bomb|mail flood|Black ?Basta|spam bomb|help ?desk (?:call|impersonat|vishing|scam)/i, [
  L('EmailEvents', 'Mailbox flooded by many senders', 'T1667', 2, K`
| where EmailDirection == "Inbound"
| summarize ${AGG}, Domains = dcount(SenderFromDomain), Subjects = make_set(Subject, 5) by RecipientEmailAddress, ${HOUR}
| where N >= 100 and Domains >= 50`, { agg: true, ip: '', ind: '"mail flood"', info: K`strcat(N, " mails from ", Domains, " domains in an hour | ", strcat_array(Subjects, " | "))` }),
]);
H('qr-code', 'E-mail and Teams', 'QR code phishing', 'Initial Access', 'A QR code moves the victim to a phone without company protection.', 'Event invitations and MFA enrolment mails.',
  /QR[- ]code|quishing/i, [
  L('EmailUrlInfo', 'Delivered mail with a QR code link', 'T1566.002', '=iff(IsFirstContact == true, 2, 3)', K`
| where UrlLocation == "QRCode"
| join kind=inner (EmailEvents | where TimeGenerated > ago(lookback) | where EmailDirection == "Inbound" and DeliveryAction == "Delivered" | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, IsFirstContact, SenderIPv4) on NetworkMessageId`, { also: ['EmailEvents'], acct: 'RecipientEmailAddress', ip: 'SenderIPv4', ind: 'UrlDomain', info: K`strcat(SenderFromAddress, " | ", Subject, " | ", Url)` }),
]);
H('teams-helpdesk', 'E-mail and Teams', 'Fake help desk on Teams', 'Initial Access', 'An outside account named "Help Desk" opens a chat and asks the user to start Quick Assist.', 'A real external support partner.',
  /Teams (?:chat|call|message|phish|vishing)|Quick Assist|vishing|fake (?:IT|help ?desk)|help ?desk impersonat/i, [
  L('CloudAppEvents', 'Outside account with a help-desk name opened a chat', 'T1566.003', 1, K`
| where Application == "Microsoft Teams" and ActionType in ("ChatCreated", "MessageSent") and tostring(RawEventData.ParticipantInfo.HasForeignTenantUsers) =~ "true"
| extend Names = tostring(RawEventData.Members)
| where strcat(Names, " ", AccountDisplayName) matches regex @"(?i)(help\s*-?desk|service\s*desk|\bit[ -]?support|tech(nical)?\s*support|microsoft\s+security|security\s+(team|operations|admin)|system\s*admin|office\s*365)"`, { ind: 'ActionType', info: K`strcat(AccountDisplayName, " | ", Names)` }),
  L('DeviceProcessEvents', 'Quick Assist started', 'T1219.002', 3, K`| where FileName =~ "QuickAssist.exe"`),
]);

// ═════════════════════════════ ENDPOINT
H('clickfix', 'Endpoint', 'ClickFix: user pasted a command', 'Execution', 'A fake CAPTCHA or "fix it" page tells the user to press Win+R and paste. Now the most common way in for infostealers.', 'An administrator using the Run box for a script.',
  /ClickFix|FileFix|fake (?:captcha|update|browser)|paste (?:a )?(?:command|code)|Win\+R|\bRunMRU\b|Lumma|SocGholish/i, [
  L('DeviceRegistryEvents', 'Command pasted into the Run box', 'T1204.004', 1, K`
| where ActionType == "RegistryValueSet" and RegistryKey endswith @"\RunMRU" and RegistryValueName != "MRUList" and not(RegistryValueData startswith "http")
| where RegistryValueData matches regex @"(?i)(https?:|frombase64|downloadstring|invoke-|\b(iwr|irm|iex|curl|certutil|bitsadmin|finger|mshta|regsvr32)(\.exe)?\b.{4,}|\b(powershell|pwsh)(\.exe)?\s.*-\w|captcha|not a robot|verif(y|ication))"`, { ind: '"RunMRU"', info: 'RegistryValueData' }),
  L('DeviceProcessEvents', 'Explorer started a script tool with a download', 'T1204.004', '=iff(FileName =~ "cmd.exe", 2, 1)', K`
| where InitiatingProcessFileName =~ "explorer.exe" and FileName in~ ("powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe", "curl.exe", "msiexec.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "ssh.exe", "finger.exe", "conhost.exe")
| where ProcessCommandLine matches regex runWords`, { need: ['runWords'] }),
]);
H('powershell', 'Endpoint', 'Suspicious PowerShell', 'Execution', 'Download-and-run in memory, hidden encoded commands and AMSI bypass are in almost every intrusion. Encoded commands are decoded for you.', 'Management scripts; the usual agents are already excluded.',
  /PowerShell|fileless|AMSI|encoded command|in-memory/i, [
  L('DeviceProcessEvents', '=strcat("PowerShell: ", What)', 'T1059.001', '=iff(What == "encoded command", 2, 1)', K`
| where FileName in~ ("powershell.exe", "pwsh.exe", "powershell_ise.exe") or ProcessVersionInfoOriginalFileName =~ "PowerShell.EXE"
| extend B64 = extract(@"(?i)\s-e(?:c|n|nc|nco\w*)?\s+[""']?([A-Za-z0-9+/=]{40,})", 1, ProcessCommandLine)
| extend Plain = iff(isempty(B64), "", replace_regex(base64_decode_tostring(B64), @"\x00", ""))
| extend Both = strcat(ProcessCommandLine, " ", Plain)
| extend What = case(
    Both matches regex @"(?i)(amsiutils|amsiinitfailed|amsiscanbuffer|amsi\.dll)", "AMSI bypass",
    Both matches regex @"(?i)(download(string|data)|(iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)\b[^|;]*\|\s*(iex|invoke-expression)|(iex|invoke-expression)\b.{0,60}(iwr|irm|webclient|webrequest|restmethod|https?:))", "download and run in memory",
    Both matches regex @"(?i)(frombase64string.{0,300}(iex|invoke|assembly|gzip|deflate|memorystream)|(iex|invoke-expression|assembly).{0,300}frombase64string)", "base64 loader",
    isnotempty(B64) and not(InitiatingProcessFileName in~ (mgmt)), "encoded command", "")
| where isnotempty(What)`, { need: ['mgmt'], ind: 'What', info: K`strcat(InitiatingProcessFileName, " > ", iff(isempty(Plain), "", strcat("[decoded] ", substring(Plain, 0, 250), " [raw] ")), ProcessCommandLine)` }),
]);
H('lolbin', 'Endpoint', 'Windows tool used to download or run code', 'Defense Evasion', 'certutil, mshta, rundll32 and friends are signed by Microsoft, so attackers use them to stay quiet.', 'Installers that call curl or msiexec.',
  /living[- ]off[- ]the[- ]land|LOLBin|LOLBAS|mshta|certutil|rundll32|regsvr32|bitsadmin|msiexec/i, [
  L('DeviceProcessEvents', 'Built-in tool with a download or script argument', '=iff(FileName in~ ("certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe"), "T1105", "T1218")', '=iff(FileName in~ ("curl.exe", "wget.exe", "msiexec.exe"), 3, 1)', K`
| where ProcessCommandLine matches regex @"(?i)(certutil.*(urlcache|verifyctl|-decode)|bitsadmin.*/(transfer|addfile)|mshta.*(https?:|javascript:|vbscript:)|regsvr32.*(/i:http|scrobj)|rundll32.*(javascript:|\\\\[\w.-]+@|https?:|davwwwroot)|msiexec.*\s[/-](i|package)\s*""?https?:|wmic.*/format:\s*""?http|\bhh(\.exe)?""?\s+""?http|finger(\.exe)?""?\s+\S*@|(curl|wget)(\.exe)?""?\s.*(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\).*\.(exe|dll|ps1|bat|cmd|vbs|js|hta|msi|zip))"
| where not(InitiatingProcessFileName in~ (mgmt))`, { need: ['mgmt'] }),
  L('DeviceNetworkEvents', 'Script or signed helper talked to the internet', 'T1218', 2, K`
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public" and not(RemoteUrl has_any (sigHosts))
| where InitiatingProcessFileName in~ ("mshta.exe", "regsvr32.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "hh.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe", "finger.exe", "msbuild.exe", "odbcconf.exe")`, { need: ['sigHosts'] }),
]);
H('office-child', 'Endpoint', 'Office, PDF or browser started a script tool', 'Execution', 'A document or a web page got code running.', 'Add-ins and browser helper programs.',
  /macro|malicious (?:document|word|excel|PDF)|weaponi[sz]ed|OneNote|browser (?:exploit|zero-day)|Chrome zero-day|WinRAR/i, [
  L('DeviceProcessEvents', 'Document app started a script tool', 'T1204.002', 1, K`| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe", "msaccess.exe", "visio.exe", "eqnedt32.exe", "AcroRd32.exe", "Acrobat.exe", "FoxitPDFReader.exe", "WinRAR.exe", "7zFM.exe", "7zG.exe")
| where FileName in~ (lolbins)`, { need: ['lolbins'] }),
  L('DeviceProcessEvents', 'Browser started a script tool', 'T1203', 2, K`| where InitiatingProcessFileName in~ (browsers) and FileName in~ (lolbins) and not(ProcessCommandLine has_any ("chrome-extension", "native-messaging", "NativeMessagingHosts", "--parent-window"))`, { need: ['browsers', 'lolbins'] }),
]);
H('rmm', 'Endpoint', 'Rare remote-access tool', 'Command and Control', 'AnyDesk, ScreenConnect, NetSupport and others look legitimate and survive reboots. Rare in your fleet means worth a look.', 'Tools your IT or a vendor uses on a few machines.',
  /\bRMM\b|remote (?:access|monitoring|management) (?:tool|software)|AnyDesk|ScreenConnect|ConnectWise|NetSupport|Atera|Splashtop|TeamViewer|RustDesk|Quick Assist|SimpleHelp/i, [
  L('DeviceProcessEvents', 'Remote-access tool on five machines or fewer', 'T1219.002', '=iff(Odd, 1, 2)', K`
| where FileName in~ (rmmTools)
| extend FromUser = FolderPath has_any (userPaths)
| summarize ${AGG}, Devices = dcount(DeviceName), Names = make_set(DeviceName, 5), Who = make_set(AccountName, 5), Paths = make_set(FolderPath, 3), Odds = countif(FromUser) by Tool = tolower(FileName)
| where Devices <= 5
| extend Odd = Odds > 0 | mv-expand DeviceName = Names to typeof(string)`, { agg: true, need: ['userPaths', 'rmmTools'], acct: 'iff(array_length(Who) == 1, tostring(Who[0]), "")', ind: 'Tool', info: K`strcat("on ", Devices, " machine(s) | ", strcat_array(Paths, ", "))` }),
]);
H('cred-dump', 'Endpoint', 'Credential dumping', 'Credential Access', 'LSASS memory, the SAM hive and NTDS.dit hold the passwords for the next step.', 'Vendor support collecting crash dumps.',
  /credential (?:dump|theft|access)|mimikatz|LSASS|NTDS|secretsdump|Kerberos ticket/i, [
  L('DeviceProcessEvents', 'Credential-dumping command', 'T1003', 1, K`
| where ProcessCommandLine matches regex @"(?i)(comsvcs(\.dll)?[""', ]+(minidump|#\+?0*24)|procdump\S*\s.*lsass|sekurlsa|lsadump|mimikatz|nanodump|pypykatz|\breg(\.exe)?""?\s+(save|export)\s+""?(hklm|hkey_local_machine)\\(sam|security|system)\b|ntdsutil.*(ifm|activate\s+instance)|esentutl.*/(y|vss).*ntds|copy.*harddiskvolumeshadowcopy.*(ntds|\\sam\b|\\system\b)|secretsdump|lazagne|rubeus|sharpdpapi|certipy|certify(\.exe)?""?\s+(find|request))"`),
  L('DeviceFileEvents', 'Credential store copied to disk', 'T1003', 1, K`| where ActionType in ("FileCreated", "FileRenamed") and (FileName matches regex @"(?i)^lsass.*\.(dmp|mdmp|zip)$" or (FileName =~ "ntds.dit" and not(FolderPath matches regex @"(?i)\\(windows\\ntds|winsxs)\\")) or FileName in~ ("sam.save", "security.save", "system.save", "sam.hiv", "security.hiv"))`),
  L('DeviceEvents', 'Program in a user folder opened LSASS', 'T1003.001', 1, K`| where ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe" and InitiatingProcessFolderPath has_any (userPaths)`, { need: ['userPaths'], ind: 'InitiatingProcessFileName', info: 'InitiatingProcessFolderPath' }),
]);
H('ad-recon', 'Endpoint', 'Active Directory discovery', 'Discovery', 'Mapping the domain happens minutes after the first foothold, well before encryption.', 'IT staff and audit tools.',
  /BloodHound|SharpHound|AdFind|reconnaissance|discovery commands|lateral movement|hands-on-keyboard|domain (?:admin|controller)/i, [
  L('DeviceProcessEvents', 'Domain mapping tool', 'T1087.002', K`=iff(ProcessCommandLine matches regex @"(?i)(nltest|dsquery|_scanner|netscan)", 2, 1)`, K`
| where ProcessCommandLine matches regex @"(?i)(\badfind|sharphound|bloodhound|azurehound|powerview|adrecon|invoke-(sharefinder|userhunter|aclscanner)|get-(netdomain|netuser|netcomputer|netgroup|domaintrust|domainuser|domaincomputer|domaingroupmember)\b|nltest(\.exe)?""?\s+/(dclist|domain_trusts|trusted_domains)|dsquery(\.exe)?""?\s+\*|setspn(\.exe)?""?\s+(-t\s+\S+\s+)?-q\s+\*/\*|adexplorer|advanced_(ip|port)_scanner|\bnetscan(\.exe)?\b)"`),
  L('DeviceProcessEvents', 'Six or more discovery commands in 10 minutes', 'T1082', '=iff(AccountName in~ ("system", "local service", "network service"), 3, 1)', K`
| where FileName in~ ("net.exe", "net1.exe", "nltest.exe", "whoami.exe", "quser.exe", "query.exe", "qwinsta.exe", "systeminfo.exe", "ipconfig.exe", "tasklist.exe", "netstat.exe", "arp.exe", "route.exe", "nslookup.exe", "klist.exe", "cmdkey.exe", "setspn.exe", "dsquery.exe", "hostname.exe", "nbtstat.exe", "gpresult.exe")
| where not(InitiatingProcessFileName in~ (mgmt))
| extend Tool = iff(FileName =~ "net1.exe", "net.exe", tolower(FileName))
| summarize ${AGG}, Tools = dcount(Tool), Cmds = make_set(ProcessCommandLine, 12), Parent = take_any(InitiatingProcessFileName) by DeviceName, AccountName, Slot = bin(TimeGenerated, 10m)
| where Tools >= 6`, { agg: true, need: ['mgmt'], ind: '"discovery burst"', info: K`strcat(Tools, " tools from ", Parent, " | ", strcat_array(Cmds, " ; "))` }),
]);
H('lateral', 'Endpoint', 'Lateral movement', 'Lateral Movement', 'Remote service, WMI or WinRM execution: how one infected PC becomes a whole domain.', 'Software deployment and admin jump hosts.',
  /lateral movement|PsExec|Impacket|\bWMI\b|WinRM|remote service|Evil-WinRM|NetExec|CrackMapExec/i, [
  L('DeviceProcessEvents', 'Remote command with output to an admin share (Impacket style)', 'T1047', 1, K`| where InitiatingProcessFileName in~ ("WmiPrvSE.exe", "services.exe", "mmc.exe", "svchost.exe", "cmd.exe") and ProcessCommandLine matches regex @"(?i)(\\\\(127\.0\.0\.1|localhost)\\(admin|c|ipc)\$\\|cmd(\.exe)?""?\s+/q\s+/c\s.+\\windows\\temp\\)"`),
  L('DeviceProcessEvents', 'Shell started through WMI or WinRM', '=iff(InitiatingProcessFileName =~ "wsmprovhost.exe", "T1021.006", "T1047")', 2, K`| where InitiatingProcessFileName in~ ("WmiPrvSE.exe", "wsmprovhost.exe") and FileName in~ (lolbins) and ProcessCommandLine matches regex runWords`, { need: ['lolbins', 'runWords'] }),
  L('DeviceProcessEvents', 'PsExec or a clone ran on this machine', 'T1569.002', 2, K`| where InitiatingProcessFileName =~ "services.exe" and (FileName in~ ("PSEXESVC.exe", "PAExec.exe", "RemComSvc.exe", "winexesvc.exe") or ProcessVersionInfoOriginalFileName =~ "psexesvc.exe" or FileName matches regex @"(?i)^PAExec-\d+")`),
  L('DeviceFileEvents', 'Program copied over the network into a Windows folder', 'T1570', 2, K`| where ActionType == "FileCreated" and RequestProtocol == "Smb" and isnotempty(RequestSourceIP) and FileName matches regex @"(?i)\.(exe|dll|bat|ps1|sys)$" and FolderPath matches regex @"(?i)^[a-z]:\\(windows|programdata|perflogs|users\\public)\\" and FolderPath !has @"\ccmcache\"`, { acct: 'RequestAccountName', ip: 'RequestSourceIP' }),
  L('DeviceLogonEvents', 'One account opened RDP to ten or more machines', 'T1021.001', 2, K`
| where ActionType == "LogonSuccess" and LogonType == "RemoteInteractive"
| summarize ${AGG}, Devices = dcount(DeviceName), Names = make_set(DeviceName, 10), RemoteIP = take_any(RemoteIP) by AccountName, ${HOUR}
| where Devices >= 10`, { agg: true, host: 'RemoteIP', ind: '"RDP fan-out"', info: K`strcat(Devices, " machines: ", strcat_array(Names, ", "))` }),
]);
H('brute-windows', 'Endpoint', 'Windows brute force', 'Credential Access', 'Many failed logons and then a success for the same account.', 'A service still using an old password.',
  /brute[- ]?force|password guess|RDP brute|dictionary attack/i, [
  ['SecurityEvent', 'Computer', 'IpAddress', 'TargetUserName', 'EventID == 4625', 'EventID == 4624', 'EventID in (4624, 4625)'],
  ['DeviceLogonEvents', 'DeviceName', 'RemoteIP', 'AccountName', 'ActionType == "LogonFailed"', 'ActionType == "LogonSuccess"', 'ActionType in ("LogonSuccess", "LogonFailed")'],
].map(([t, host, ip, user, no, yes, both]) => L(t, '=iff(Hit > 0, "Brute force, then a successful logon", "Brute force on Windows logon")', 'T1110.001', '=iff(Hit > 0, 1, 2)', K`
| where ${both} and isnotempty(${ip}) and ${ip} !in ("-", "127.0.0.1", "::1") and ${user} !endswith "$"
| extend Who = tolower(${user})
| summarize ${SPAN}, N = countif(${no}), FirstNo = minif(TimeGenerated, ${no}), LastOk = maxif(TimeGenerated, ${yes}), Tried = make_set_if(Who, ${no}, 200), Got = make_set_if(Who, ${yes}, 200) by ${host}, ${ip}, ${HOUR}
| where N >= 30
| extend Same = set_intersect(Tried, Got) | extend Hit = iff(LastOk > FirstNo, array_length(Same), 0)`, { agg: true, acct: 'iff(Hit > 0, tostring(Same[0]), iff(array_length(Tried) == 1, tostring(Tried[0]), ""))', ip, ind: 'strcat(array_length(Tried), " accounts tried")',
  info: K`strcat(N, " failures | tried ", strcat_array(array_slice(Tried, 0, 9), ", "), iff(Hit > 0, strcat(" | succeeded: ", strcat_array(Same, ", ")), ""))` })));
H('edr-tamper', 'Endpoint', 'Security tools switched off', 'Defense Evasion', 'Turning off Defender, adding exclusions or stopping agents comes just before the real attack.', 'Software that adds its own exclusion during setup.',
  /disabl(?:e|ed|ing) (?:security|Defender|antivirus|EDR|AV)|EDR[- ]?(?:kill|evasion|bypass|silenc)|tamper|exclusion|BYOVD/i, [
  L('DeviceProcessEvents', 'Command that weakens protection', 'T1685', '=iff(ProcessCommandLine has_any ("ExclusionPath", "ExclusionProcess", "ExclusionExtension"), 2, 1)', K`
| where ProcessCommandLine matches regex @"(?i)(set-mppreference.*(-disable\w+\s+(\$true|1)|-exclusion\w+)|add-mppreference.*-exclusion\w+|mpcmdrun.*-removedefinitions|\b(sc|net1?)(\.exe)?""?\s+(stop|config|delete)\s+""?(windefend|sense|wdnissvc|wscsvc|mpssvc|sysmon\w*|eventlog|csagent|csfalconservice|sentinelagent|sophos|elastic|wazuh)|netsh(\.exe)?""?\s+advfirewall\s+set\s+\w+\s+state\s+off|disableantispyware|fltmc(\.exe)?""?\s+unload|taskkill.*(msmpeng|mssense|csfalcon|sentinelagent|sophos)|auditpol(\.exe)?""?\s+/(clear|remove)|wevtutil(\.exe)?""?\s+sl\s.*/e:false|bcdedit.*safeboot)"
| where not(InitiatingProcessFileName in~ (mgmt))`, { need: ['mgmt'] }),
  L('DeviceRegistryEvents', 'Defender turned off in the registry', 'T1685', 1, K`
| where ActionType == "RegistryValueSet" and RegistryKey has "Windows Defender" and RegistryValueName in~ ("DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableIOAVProtection", "DisableScanOnRealtimeEnable") and RegistryValueData in ("1", "0x1", "0x00000001")
| where InitiatingProcessFileName !in~ ("MsMpEng.exe", "svchost.exe")`),
  L('DeviceEvents', 'Defender blocked a tampering attempt', 'T1685', 3, K`| where ActionType == "TamperingAttempt"`, { ind: 'InitiatingProcessFileName', info: K`strcat(InitiatingProcessFileName, " | ", InitiatingProcessCommandLine, " | ", RegistryKey, " ", RegistryValueName)` }),
]);
H('vuln-driver', 'Endpoint', 'Vulnerable or malicious driver', 'Privilege Escalation', 'Attackers bring an old signed driver to kill the EDR from the kernel. The list of bad hashes is read live from loldrivers.io.', 'Old hardware tools that still ship such a driver.',
  /BYOVD|vulnerable driver|kernel driver|EDR[- ]?kill|signed driver/i, [
  L('DeviceEvents', 'Known bad driver loaded', 'T1068', '=iff(FolderPath has_any (userPaths), 1, 2)', K`| where ActionType == "DriverLoad" and SHA256 in (badDrivers)`, { need: ['userPaths', 'badDrivers'], ind: 'FileName', info: K`strcat(FolderPath, " | ", SHA256)` }),
  L('DeviceEvents', 'Driver loaded from a user folder', 'T1068', 1, K`| where ActionType == "DriverLoad" and FolderPath has_any (userPaths)`, { need: ['userPaths'], ind: 'FileName', info: K`strcat(FolderPath, " | ", SHA256)` }),
  L('DeviceFileEvents', 'Known bad driver written to disk', 'T1068', 2, K`| where ActionType == "FileCreated" and FileName endswith ".sys" and SHA256 in (badDrivers)`, { need: ['badDrivers'] }),
]);
H('ransomware', 'Endpoint', 'Ransomware preparation and encryption', 'Impact', 'Deleting shadow copies, a ransom note in many folders, or hundreds of files renamed in minutes.', 'Backup software that manages shadow copies.',
  /ransomware|extortion|encrypt(?:s|ed|ing|or)\b|shadow cop|double extortion|leak site/i, [
  L('DeviceProcessEvents', 'Backups or recovery removed', 'T1490', 1, '| where ProcessCommandLine matches regex recovery', { need: ['recovery'] }),
  L('SecurityEvent', 'Backups or recovery removed (Windows log)', 'T1490', 1, '| where EventID == 4688 and CommandLine matches regex recovery', { need: ['recovery'], ind: 'Process', info: 'CommandLine' }),
  L('DeviceFileEvents', 'Same ransom note in 20 or more folders', 'T1486', 1, K`
| where ActionType == "FileCreated" and FileName matches regex @"(?i)(read[ _-]?me|recover|restore|decrypt|unlock|ransom|how[ _-]?to|your[ _-]?files).{0,40}\.(txt|html?|hta)$" and FileName !in~ ("readme.txt", "readme.html", "readme.htm")
| where InitiatingProcessFileName !in~ ("git.exe", "node.exe", "msiexec.exe", "tar.exe", "python.exe", "7zG.exe", "TiWorker.exe")
| extend Folder = extract(@"^(.*)[\\/]", 1, FolderPath)
| summarize ${AGG}, Folders = dcount(Folder), Some = make_set(Folder, 4) by DeviceName, FileName, InitiatingProcessFileName, InitiatingProcessAccountName, ${HOUR}
| where Folders >= 20`, { agg: true, info: K`strcat(InitiatingProcessFileName, " wrote it to ", Folders, " folders: ", strcat_array(Some, ", "))` }),
  L('DeviceFileEvents', 'Documents renamed to a new extension in bulk', 'T1486', 1, K`
| where ActionType == "FileRenamed" and isnotempty(PreviousFileName)
| extend Ext = tolower(extract(@"\.([A-Za-z0-9_-]{2,24})$", 1, FileName)), Old = tolower(extract(@"\.([A-Za-z0-9]{2,6})$", 1, PreviousFileName))
| where Ext != Old and Old in ("doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "jpg", "jpeg", "png", "csv", "sql", "mdf", "bak", "zip", "vhdx", "vmdk", "pst", "dwg", "accdb") and Ext !in ("tmp", "crdownload", "partial", "bak", "old")
| summarize ${AGG}, Some = make_set(FileName, 4) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, Ext, Slot = bin(TimeGenerated, 10m)
| where N >= 100`, { agg: true, ind: 'strcat(".", Ext)', info: K`strcat(InitiatingProcessFileName, " renamed ", N, " files in 10 minutes: ", strcat_array(Some, ", "))` }),
]);
H('exfil', 'Endpoint', 'Data leaving with a copy tool', 'Exfiltration', 'rclone, MEGA and password-protected archives are the standard way to steal data before encryption.', 'Backup jobs and web teams using WinSCP.',
  /exfiltrat|rclone|MEGA(?:sync)?\b|data theft|stole (?:\d|data|files)|WinSCP|FileZilla/i, [
  L('DeviceProcessEvents', 'Copy tool used by ransomware crews', 'T1567.002', '=iff(Rc or ProcessCommandLine has_any ("mega-put", "mega-login"), 1, 3)', K`
| extend Rc = ProcessVersionInfoProductName has "rclone" or FileName has "rclone" or ProcessCommandLine matches regex @"(?i)\b(copy|sync|copyto|move)\b.+\s--(config|transfers|multi-thread-streams|no-check-certificate)"
| where Rc or FileName in~ ("megacmd.exe", "megasync.exe", "megaclient.exe", "restic.exe", "kopia.exe", "pscp.exe", "winscp.exe", "winscp.com", "filezilla.exe", "s5cmd.exe", "freefilesync.exe") or ProcessCommandLine has_any ("mega-put", "mega-login")`),
  L('DeviceNetworkEvents', 'Connection to a file-drop site', 'T1567.002', '=iff(InitiatingProcessFileName in~ (browsers), 3, 1)', K`| where RemoteUrl has_any (dropSites) and ActionType != "ConnectionFailed"`, { need: ['dropSites', 'browsers'] }),
  L('DeviceProcessEvents', 'Archive with a password', 'T1560.001', 2, K`| where ProcessCommandLine matches regex @"(?i)\b(7z[ar]?|7zg|rar|winrar)(\.exe)?""?\s+a\b.*\s-(hp|p)\S"`),
]);
H('persistence', 'Endpoint', 'New autostart', 'Persistence', 'Run keys, tasks and services that start a script or a file in a temp folder.', 'A few badly made installers.',
  /persistence|scheduled task|run key|autostart|startup folder|WMI subscription|backdoor/i, [
  L('DeviceRegistryEvents', 'Run key starts a script or temp file', 'T1547.001', 1, K`
| where ActionType == "RegistryValueSet" and RegistryKey has_any (@"CurrentVersion\Run", @"CurrentVersion\RunOnce", @"Winlogon", @"Image File Execution Options")
| where RegistryValueData matches regex @"(?i)(powershell|pwsh|mshta|wscript|cscript|regsvr32|rundll32.*(\\temp\\|\\appdata\\|\\programdata\\)|cmd(\.exe)?""?\s+/c|\\windows\\temp\\|\\local\\temp\\|\\users\\public\\|\\perflogs\\|\.(js|jse|vbs|vbe|hta|bat|ps1)\b)"`),
  L('DeviceEvents', 'Scheduled task starts a script or temp file', 'T1053.005', 1, K`
| where ActionType == "ScheduledTaskCreated"
| extend A = parse_json(tostring(AdditionalFields)) | extend Task = tostring(A.TaskName), Body = tostring(A.TaskContent)
| where Body matches regex @"(?i)<Command>[^<]*(powershell|pwsh|mshta|wscript|cscript|regsvr32|\\temp\\|\\users\\public\\|\\perflogs\\)" or Body matches regex @"(?i)(<Arguments>[^<]*(https?:|frombase64|downloadstring|\s-enc))"
| where Task !startswith @"\Microsoft\" and not(InitiatingProcessFileName in~ (mgmt))`, { need: ['mgmt'], ind: 'Task', info: K`strcat(InitiatingProcessFileName, " created ", Task, " | ", extract(@"(?s)<Exec>(.*?)</Exec>", 1, Body))` }),
  L('DeviceEvents', 'Service starts a shell or a file in a temp folder', 'T1543.003', 1, K`
| where ActionType == "ServiceInstalled" and strcat(FolderPath, " ", ProcessCommandLine) matches regex @"(?i)(comspec|cmd(\.exe)?""?\s+/c|powershell|\\temp\\|\\users\\public\\|\\perflogs\\|\\\\127\.0\.0\.1\\|\\appdata\\)"`, { ind: 'FileName', info: K`strcat(FolderPath, " | ", ProcessCommandLine)` }),
  L('DeviceFileEvents', 'Script or program placed in the Startup folder', 'T1547.001', 2, K`| where ActionType in ("FileCreated", "FileRenamed") and FolderPath has @"\Start Menu\Programs\Startup\" and FileName matches regex @"(?i)\.(exe|js|jse|vbs|vbe|bat|cmd|ps1|hta|url|scr|lnk)$" and InitiatingProcessFileName !in~ ("msiexec.exe", "ONENOTE.EXE", "explorer.exe")`),
  L('DeviceEvents', 'WMI event subscription created', 'T1546.003', 1, K`| where ActionType == "WmiBindEventFilterToConsumer"`, { ind: 'InitiatingProcessFileName', info: 'tostring(AdditionalFields)' }),
]);
H('masquerade', 'Endpoint', 'Renamed or misplaced Windows tool', 'Defense Evasion', 'powershell.exe renamed to update.exe, or an svchost.exe outside the Windows folder.', 'Portable admin toolkits.',
  /masquerad|renamed|disguis|impersonat\w+ (?:a )?(?:legitimate|system) (?:process|file|binary)/i, [
  L('DeviceProcessEvents', 'Windows tool running under another name', 'T1036.003', 1, K`
| extend Real = tolower(ProcessVersionInfoOriginalFileName) | where Real in ("cmd.exe", "powershell.exe", "pwsh.dll", "rundll32.exe", "regsvr32.exe", "certutil.exe", "mshta.exe", "wscript.exe", "cscript.exe", "bitsadmin.exe", "psexec.c", "procdump", "msbuild.exe", "curl.exe", "installutil.exe")
| extend Want = replace_regex(Real, @"\.(exe|dll|c)$", "")
| where not(tolower(FileName) startswith Want) and FolderPath !has @"\WinSxS\"`, { info: K`strcat("really ", ProcessVersionInfoOriginalFileName, " | ", FolderPath, " | ", ProcessCommandLine)` }),
  L('DeviceProcessEvents', 'System process outside the Windows folder', 'T1036.005', 1, K`
| where FileName in~ ("svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "explorer.exe", "RuntimeBroker.exe")
| where isnotempty(FolderPath) and not(FolderPath matches regex @"(?i)^(\\device\\harddiskvolume\d+|[a-z]:|\\\\\?\\[a-z]:)?\\(windows|\$windows\.~bt|windows\.old)\\")`, { info: K`strcat(FolderPath, " | ", ProcessCommandLine)` }),
]);
H('injection', 'Endpoint', 'Code injected into another process', 'Defense Evasion', 'Malware hides inside a trusted process such as explorer.exe.', 'Accessibility and remote-support tools.',
  /process injection|process hollowing|reflective|inject(?:s|ed|ing)? (?:code|into|shellcode)|Cobalt Strike|Sliver/i, [
  L('DeviceEvents', 'Program in a user folder injected into another process', 'T1055', 1, K`| where ActionType in ("CreateRemoteThreadApiCall", "QueueUserApcRemoteApiCall", "SetThreadContextRemoteApiCall", "NtMapViewOfSectionRemoteApiCall", "MemoryRemoteProtect") and InitiatingProcessFolderPath has_any (userPaths) and InitiatingProcessFileName != FileName`, { need: ['userPaths'], ind: 'strcat(InitiatingProcessFileName, " > ", FileName)', info: K`strcat(ActionType, " | ", InitiatingProcessFolderPath, " > ", FileName)` }),
]);
H('sideload', 'Endpoint', 'DLL side-loading', 'Defense Evasion', 'A trusted program in a user folder loads a fake system DLL lying next to it.', 'Portable applications.',
  /side-?load|DLL (?:hijack|search order|proxy)|PlugX|Korplug/i, [
  L('DeviceImageLoadEvents', 'System DLL name loaded from a user folder', 'T1574.001', 2, K`
| where FolderPath has_any (userPaths) and InitiatingProcessFolderPath has_any (userPaths)
| where FileName in~ ("version.dll", "wtsapi32.dll", "cryptsp.dll", "winhttp.dll", "userenv.dll", "profapi.dll", "msimg32.dll", "uxtheme.dll", "dwmapi.dll", "propsys.dll", "cryptbase.dll", "secur32.dll", "netapi32.dll", "winmm.dll", "iphlpapi.dll", "mpr.dll", "sspicli.dll", "wininet.dll", "urlmon.dll", "dbgcore.dll", "mscoree.dll", "wbemcomn.dll")`, { need: ['userPaths'] }),
]);
H('infostealer', 'Endpoint', 'Infostealer activity', 'Credential Access', 'Browser password and cookie databases copied to a temp folder, or a browser started in debug mode to read cookies.', 'Browser migration and test automation.',
  /infostealer|stealer|Lumma|RedLine|Vidar|StealC|Rhadamanthys|browser (?:credential|password|cookie)s?|cookie theft/i, [
  L('DeviceFileEvents', 'Browser password or cookie file copied', 'T1555.003', 1, K`
| where ActionType in ("FileCreated", "FileRenamed") and FileName in~ ("Login Data", "Web Data", "Cookies", "Local State", "logins.json", "key4.db", "cookies.sqlite", "Login Data For Account")
| where not(FolderPath has_any (@"\User Data\", @"\Mozilla\Firefox\Profiles\", @"\Opera Software\", "/Library/Application Support/", "/.config/", "/.mozilla/")) and not(InitiatingProcessFileName in~ (browsers))
| where not(FolderPath matches regex @"(?i)\\AppData\\Roaming\\[^\\]+\\(Network\\)?(Cookies|Local State|Web Data)$")`, { need: ['browsers'] }),
  L('DeviceProcessEvents', 'Browser started with remote debugging', 'T1539', 2, K`| where FileName in~ (browsers) and ProcessCommandLine has "remote-debugging-port" and not(InitiatingProcessFileName in~ (browsers)) and InitiatingProcessFileName !in~ ("chromedriver.exe", "msedgedriver.exe", "geckodriver.exe", "node.exe", "Code.exe", "devenv.exe", "Cursor.exe", "explorer.exe")`, { need: ['browsers'] }),
]);
H('dev-supply', 'Endpoint', 'Malicious package on a developer machine', 'Initial Access', 'npm, PyPI and editor extensions run code during install and steal tokens.', 'Packages that legitimately download a binary.',
  /npm (?:package|supply|worm)|PyPI|supply[- ]chain|Shai-Hulud|malicious (?:package|extension|repositor)|VS ?Code extension|typosquat|GlassWorm|GitHub (?:token|action)/i, [
  L('DeviceProcessEvents', 'Package install started a download or shell', 'T1195.001', 1, K`
| where InitiatingProcessFileName in~ ("node.exe", "npm.exe", "bun.exe", "pnpm.exe", "yarn.exe", "python.exe", "pip.exe", "uv.exe", "node", "npm", "bun", "python3", "pip3", "uv")
| where InitiatingProcessCommandLine has_any ("install", "postinstall", "preinstall", "setup.py", "node-gyp") and (FileName in~ (lolbins) or FileName in ("sh", "bash", "curl", "wget"))
| where ProcessCommandLine matches regex runWords and not(ProcessCommandLine has_any ("registry.npmjs.org", "nodejs.org", "pypi.org", "pythonhosted.org", "github.com"))`, { need: ['lolbins', 'runWords'] }),
  L('DeviceProcessEvents', 'Secret scanner or worm file run by a package', 'T1552.001', 1, K`| where ProcessCommandLine has_any ("trufflehog", "bun_environment.js", "setup_bun.js", "shai-hulud", "gitleaks") and InitiatingProcessFileName in~ ("node.exe", "bun.exe", "npm.exe", "python.exe", "cmd.exe", "node", "bun", "sh", "bash", "python3")`),
  L('DeviceFileEvents', 'File name used by package worms', 'T1195.001', 1, K`| where FileName in~ ("bun_environment.js", "setup_bun.js", "shai-hulud-workflow.yml", "shai-hulud.yaml")`),
]);
H('tunnel', 'Endpoint', 'Hidden tunnel out of the network', 'Command and Control', 'cloudflared, ngrok, chisel or reverse SSH give an attacker a way back in without opening a port.', 'Developers showing a local site.',
  /cloudflared|ngrok|tunnel(?:l?ing)?|chisel|\bfrp\b|reverse (?:proxy|SSH)|ligolo|\bSOCKS/i, [
  L('DeviceProcessEvents', 'Tunnel tool started', 'T1572', '=iff(FolderPath has_any (userPaths), 1, 2)', K`
| where FileName in~ ("cloudflared.exe", "ngrok.exe", "chisel.exe", "frpc.exe", "gost.exe", "ligolo.exe", "ligolo-ng.exe", "bore.exe", "localtonet.exe", "cloudflared", "ngrok", "chisel", "frpc")
    or ProcessCommandLine matches regex @"(?i)(tunnel\s+(--url|run)\s|\bchisel\S*\s+client\s|\bssh(\.exe)?""?\s.*\s-R\s*\S*\d+:|plink(\.exe)?""?\s.*\s-R\s)"`, { need: ['userPaths'] }),
  L('DeviceNetworkEvents', 'Connection to a tunnel service', 'T1572', '=iff(InitiatingProcessFileName in~ (browsers), 3, 2)', K`| where RemoteUrl has_any ("argotunnel.com", "trycloudflare.com", "ngrok.io", "ngrok-free.app", "ngrok.com", "ngrok-agent.com", "devtunnels.ms", "loca.lt", "serveo.net", "localhost.run", "pinggy.io", "portmap.io", "bore.pub")`, { need: ['browsers'] }),
]);
H('beacon', 'Endpoint', 'Quiet program that calls home all day', 'Command and Control', 'A program in a user folder that talks to an address almost nobody else uses, hour after hour.', 'Niche desktop applications with their own update server.',
  /\bC2\b|command[- ]and[- ]control|beacon|Cobalt Strike|Sliver|Havoc|backdoor/i, [
  L('DeviceNetworkEvents', 'Steady connection to a rare address', 'T1071.001', 2, K`
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public" and InitiatingProcessFolderPath has_any (userPaths) and not(InitiatingProcessFileName in~ (browsers))
| extend Dest = coalesce(tostring(split(replace_regex(RemoteUrl, @"^\w+://", ""), "/")[0]), RemoteIP), Hr = bin(TimeGenerated, 1h)
| summarize ${AGG}, Devices = dcount(DeviceName), Hours = dcount(Hr), DeviceName = take_any(DeviceName), InitiatingProcessAccountName = take_any(InitiatingProcessAccountName), RemoteIP = take_any(RemoteIP), Path = take_any(InitiatingProcessFolderPath) by InitiatingProcessFileName, Dest
| where Devices <= 2 and Hours >= 12`, { hunt: true, agg: true, need: ['userPaths', 'browsers'], ind: 'Dest', info: K`strcat(InitiatingProcessFileName, " active in ", Hours, " different hours | ", Path)` }),
]);
H('linux', 'Endpoint', 'Linux reverse shell or miner', 'Execution', 'Exploited Linux servers almost always get one of these within minutes.', 'Install scripts that pipe curl into a shell.',
  /Linux|cryptomin|XMRig|reverse shell|\bELF\b|container|Kubernetes|ESXi/i, [
  L('DeviceProcessEvents', 'Reverse shell or miner command', '=iff(ProcessCommandLine has_any ("xmrig", "stratum"), "T1496.001", "T1059.004")', K`=iff(ProcessCommandLine matches regex @"(curl|wget)\s[^|]*\|", 2, 1)`, K`
| where ProcessCommandLine matches regex @"(?i)(/dev/tcp/\d|\bnc(at)?\s+.*-e\s*/bin/|mkfifo\s+/tmp/|python\d?\s+-c\s+.*socket.*(subprocess|pty)|xmrig|stratum\+(tcp|ssl)|(curl|wget)\s+[^|]*\|\s*(ba|da)?sh\b|chattr\s+-[ia]+\s|base64\s+(-d|--decode)\s*\|\s*(ba|da)?sh)"`),
  L('Syslog', 'Reverse shell or miner in the system log', 'T1059.004', 1, K`| where SyslogMessage matches regex @"(?i)(/dev/tcp/\d|\bnc(at)?\s+.*-e\s*/bin/|stratum\+(tcp|ssl)|xmrig|base64\s+(-d|--decode)\s*\|\s*(ba|da)?sh)"`),
]);
H('new-admin', 'Endpoint', 'New administrator', 'Persistence', 'A new member in Domain Admins or in a local Administrators group.', 'Joiners and approved access changes.',
  /new (?:admin|account)|creat(?:e|ed|ing) (?:a )?(?:new )?(?:local )?(?:admin|account|user)|backdoor account|persistence/i, [
  L('SecurityEvent', 'Member added to a privileged group', 'T1098.007', '=iff(TargetUserName has_any ("Domain Admins", "Enterprise Admins", "Schema Admins"), 1, 2)', K`
| where EventID in (4728, 4732, 4756) and TargetUserName has_any ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Backup Operators", "Account Operators", "Server Operators", "DnsAdmins", "Group Policy Creator Owners", "ESX Admins")`, { acct: 'coalesce(SubjectAccount, SubjectUserName)', ind: 'TargetUserName', info: K`strcat(coalesce(SubjectAccount, SubjectUserName), " added ", coalesce(MemberName, MemberSid), " to ", TargetUserName)` }),
  L('DeviceProcessEvents', 'Account or admin added from the command line', 'T1136.001', 1, K`| where ProcessCommandLine matches regex @"(?i)(\bnet1?(\.exe)?""?\s+user\s+\S+\s+\S+.*/add|\bnet1?(\.exe)?""?\s+(localgroup|group)\s+.*admin.*/add|new-localuser|add-localgroupmember.*admin)" and not(InitiatingProcessFileName in~ (mgmt))`, { need: ['mgmt'] }),
]);
H('log-cleared', 'Endpoint', 'Logs cleared', 'Defense Evasion', 'Clearing the event log is almost never routine.', 'Building a new server image.',
  /clear(?:ed|ing|s)? (?:the )?(?:event )?logs|anti-?forensic|cover(?:ed|ing)? (?:their )?tracks|indicator removal/i, [
  L('SecurityEvent', 'Windows security log cleared', 'T1685.005', 1, '| where EventID == 1102', { ind: '"event 1102"' }),
  L('DeviceProcessEvents', 'Command that clears logs or history', 'T1685.005', 1, K`| where ProcessCommandLine matches regex @"(?i)(wevtutil(\.exe)?""?\s+(cl|clear-log)\s|clear-eventlog|remove-eventlog|clear-winevent|history\s+-c\b|rm\s+-rf?\s+/var/log)"`),
  L('DeviceEvents', 'Windows security log cleared (Defender)', 'T1685.005', 1, '| where ActionType == "SecurityLogCleared"', { ind: 'ActionType' }),
]);
H('eop', 'Endpoint', 'Normal user became SYSTEM', 'Privilege Escalation', 'A shell with SYSTEM rights started by a program that had none: a local exploit worked.', 'Some old installers.',
  /elevation of privilege|privilege escalation|\bEoP\b|local privilege|SYSTEM privileges/i, [
  L('DeviceProcessEvents', 'Medium-integrity program started a SYSTEM shell', 'T1068', 1, K`
| where ProcessIntegrityLevel =~ "System" and InitiatingProcessIntegrityLevel in~ ("Medium", "Low", "Untrusted") and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "whoami.exe", "net.exe", "reg.exe", "mshta.exe")
| where InitiatingProcessFileName !in~ ("services.exe", "svchost.exe", "msiexec.exe", "TrustedInstaller.exe", "consent.exe", "wininit.exe")`),
]);
H('kerberoast', 'Active Directory', 'Kerberoasting', 'Credential Access', 'Any user can request service tickets and crack weak service passwords offline.', 'Old systems that still use RC4.',
  /Kerberoast|AS-REP|Kerberos|service account|Active Directory/i, [
  L('SecurityEvent', 'Service tickets requested with weak encryption', 'T1558.003', '=iff(Services >= 5, 1, 3)', K`
| where EventID == 4769 and EventData has "TicketEncryptionType" and EventData matches regex @"TicketEncryptionType"">0x(17|18)<" and EventData matches regex @"""Status"">0x0<"
| extend Svc = coalesce(ServiceName, extract(@"ServiceName"">([^<]+)<", 1, EventData)), User = coalesce(TargetUserName, extract(@"TargetUserName"">([^<]+)<", 1, EventData)), Ip = replace_string(coalesce(IpAddress, extract(@"IpAddress"">([^<]+)<", 1, EventData)), "::ffff:", "")
| where Svc !endswith "$" and Svc !~ "krbtgt" and User !contains "$"
| summarize ${AGG}, Services = dcount(Svc), Names = make_set(Svc, 10), Computer = take_any(Computer) by User, Ip, ${HOUR}`, { agg: true, acct: 'User', ip: 'Ip', ind: '"RC4 service ticket"', info: K`strcat(Services, " services: ", strcat_array(Names, ", "))` }),
  L('SecurityEvent', 'Account without Kerberos pre-authentication', 'T1558.004', 2, K`| where EventID == 4768 and EventData matches regex @"PreAuthType"">0<" and EventData matches regex @"""Status"">0x0<" and not(EventData matches regex @"TargetUserName"">[^<]*\$<")`, { acct: K`coalesce(TargetUserName, extract(@"TargetUserName"">([^<]+)<", 1, EventData))`, ip: K`replace_string(coalesce(IpAddress, extract(@"IpAddress"">([^<]+)<", 1, EventData)), "::ffff:", "")`, ind: '"AS-REP roastable"' }),
]);
H('dcsync', 'Active Directory', 'DCSync: copying all domain passwords', 'Credential Access', 'A normal account asks a domain controller to replicate password data. Only domain controllers and Entra Connect should do that.', 'Entra Connect (MSOL_ accounts are excluded).',
  /DCSync|domain controller|NTDS|domain (?:compromise|dominance)|Mimikatz/i, [
  L('SecurityEvent', 'Password replication by a non-DC account', 'T1003.006', 1, K`
| where EventID == 4662 and ObjectServer == "DS" and AccountType != "Machine" and Properties has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c")
| where SubjectUserName !endswith "$" and SubjectUserName !startswith "MSOL_" and SubjectUserName !startswith "AAD_"`, { acct: 'coalesce(SubjectAccount, SubjectUserName)', ind: '"directory replication"' }),
]);
H('alert-chain', 'Endpoint', 'Several attack stages on one host', 'Discovery', 'Single low alerts are easy to close. Three different ones on the same machine in a day are an intrusion.', 'Security-test machines.',
  /intrusion|multi-stage|kill chain|hands-on-keyboard|ransomware/i, [
  L('SecurityAlert', 'Three or more different alerts and tactics in a day', 'T1204', 1, K`
| where isnotempty(CompromisedEntity) and ProductName !in ("Azure Sentinel", "Microsoft Sentinel")
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize ${AGG}, Alerts = make_set(AlertName, 10), Stages = make_set(Tactics, 10), Kinds = dcount(AlertName), Steps = dcount(Tactics) by CompromisedEntity, Slot = bin(TimeGenerated, 1d)
| where Kinds >= 3 and Steps >= 3`, { hunt: true, agg: true, ind: 'strcat(Kinds, " different alerts")', info: K`strcat(strcat_array(Alerts, " ; "), " | ", strcat_array(Stages, ", "))` }),
]);

// ═════════════════════════════ WEB AND NETWORK
H('webshell', 'Web and network', 'Web shell', 'Persistence', 'The web server process starts a shell or writes a new script file: someone already got in.', 'Deployment tools that run through IIS.',
  /web ?shell|SharePoint|Exchange Server|ToolShell|deseriali[sz]ation|\bIIS\b|Tomcat|WebLogic|Confluence|remote code execution|\bRCE\b|file upload/i, [
  L('DeviceProcessEvents', 'Web server started a shell', 'T1505.003', '=iff(InitiatingProcessFileName in~ ("w3wp.exe", "php-cgi.exe", "UMWorkerProcess.exe", "httpd.exe", "nginx.exe", "php-fpm", "apache2", "httpd"), 1, 2)', K`
| where InitiatingProcessFileName in~ (webProcs) and (FileName in~ (lolbins) or FileName in~ ("whoami.exe", "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe", "ipconfig.exe", "tasklist.exe", "quser.exe", "hostname.exe", "nslookup.exe", "sh", "bash", "dash", "curl", "wget", "whoami", "id", "uname", "python3", "perl"))
| where InitiatingProcessFileName !in~ ("java.exe", "node.exe", "java", "node") or InitiatingProcessAccountName in~ ("system", "network service", "local service", "www-data", "tomcat", "apache", "nginx", "root")   // developer PCs run node and java too`, { need: ['webProcs', 'lolbins'] }),
  L('DeviceFileEvents', 'Web server wrote a script file', 'T1505.003', 1, K`
| where ActionType in ("FileCreated", "FileRenamed", "FileModified") and InitiatingProcessFileName in~ (webProcs)
| where FileName matches regex @"(?i)(\.(aspx|ashx|asmx|asp|cshtml|jsp|jspx|war|php\d?|phtml|cfm)|^(web|applicationHost)\.config)$" and FolderPath !has "Temporary ASP.NET Files"
| where FolderPath has_any (@"\inetpub\", @"\wwwroot\", @"\webapps\", @"\FrontEnd\HttpProxy\", @"\TEMPLATE\LAYOUTS\", @"\htdocs\", "/var/www/", "/webapps/", "/html/")`, { need: ['webProcs'] }),
  L('DeviceProcessEvents', 'IIS module added', 'T1505.004', 2, K`| where ProcessCommandLine matches regex @"(?i)(appcmd(\.exe)?""?\s+(install|add)\s+module|new-webglobalmodule|gacutil(\.exe)?""?\s+[/-]i)" and not(InitiatingProcessFileName in~ (mgmt))`, { need: ['mgmt'] }),
]);
H('web-exploit', 'Web and network', 'Exploit request that got an answer', 'Initial Access', 'Scanners try exploits all day. Only the ones your server answered with 200 or 500 matter.', 'Search pages that echo any text, security scanners you ordered.',
  /exploit(?:ed|ation|s|ing)? .{0,60}(?:web|server|application|portal|plugin)|SQL injection|path traversal|Log4Shell|command injection|remote code execution|\bRCE\b|\bIIS\b/i, [
  L('W3CIISLog', '=strcat("IIS answered: ", Attack)', 'T1190', '=iff(Attack in ("XSS", "SQL injection", "Web shell parameter"), 2, 1)', K`
| where scStatus startswith "2" or scStatus startswith "5"
| extend U = strcat(csUriStem, iff(csUriQuery == "-", "", strcat("?", csUriQuery))), Head = strcat(csUserAgent, " ", csReferer)
| where U matches regex urlHint or Head has "jndi"
| extend Attack = coalesce(webAttack(coalesce(url_decode(U), U)), iff(Head has "jndi", "Log4Shell", "")) | where isnotempty(Attack)`, { need: ['urlHint', 'webAttack'], ind: 'Attack' }),
  L('CloudflareV2_CL', '=strcat("Cloudflare let through: ", Attack)', 'T1190', '=iff(Attack in ("XSS", "SQL injection", "Web shell parameter"), 2, 1)', K`
| where (EdgeResponseStatus between (200 .. 299) or EdgeResponseStatus >= 500) and (ClientRequestURI matches regex urlHint or ClientRequestUserAgent has "jndi")
| extend Attack = coalesce(webAttack(coalesce(url_decode(ClientRequestURI), ClientRequestURI)), iff(ClientRequestUserAgent has "jndi", "Log4Shell", "")) | where isnotempty(Attack)`, { need: ['urlHint', 'webAttack'], ind: 'Attack' }),
]);
H('web-sensitive', 'Web and network', 'Sensitive file was served', 'Credential Access', 'web.config, .env, .git or a database backup downloaded from your own site.', 'A download area that offers .zip files.',
  /exposed (?:\.env|\.git|config|backup|secrets?)|sensitive (?:file|data) expos|information disclosure|misconfigur/i, [
  L('W3CIISLog', 'IIS served a sensitive file', 'T1552.001', '=iff(What has_any ("zip", "7z", "rar", "tar", "gz"), 3, 1)', K`
| where scStatus == "200" and csMethod in ("GET", "POST")
| extend What = extract(fileHint, 1, coalesce(url_decode(csUriStem), csUriStem)) | where isnotempty(What)`, { need: ['fileHint'] }),
  L('CloudflareV2_CL', 'A site behind Cloudflare served a sensitive file', 'T1552.001', '=iff(What has_any ("zip", "7z", "rar", "tar", "gz"), 3, 1)', K`
| where EdgeResponseStatus == 200 and tostring(column_ifexists("EdgeResponseContentType", "")) !has "html"
| extend What = extract(fileHint, 1, ClientRequestPath) | where isnotempty(What)`, { need: ['fileHint'] }),
]);
H('web-scan', 'Web and network', 'Scanner on your website', 'Reconnaissance', 'Who is mapping your site right now, and which paths they really found.', 'Uptime monitors and approved scanners.',
  /mass scan|scanning activity|exploitation attempts|GreyNoise|honeypot|botnet/i, [
  L('W3CIISLog', 'Directory or vulnerability scan', 'T1595.003', '=iff(tostring(Tools) has "artex", 1, 3)', K`
| extend Miss = scStatus in ("404", "403", "400", "405"), Tool = tolower(extract(@"(?i)(sqlmap|nikto|nuclei|nmap|masscan|zgrab|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|acunetix|netsparker|invicti|openvas|nessus|wpscan|hydra|metasploit|commix|whatweb|jaeles|arachni|havij|artex)", 1, csUserAgent))
| summarize ${AGG}, Missing = dcountif(csUriStem, Miss), Tools = make_set_if(Tool, isnotempty(Tool), 3), Found = make_set_if(csUriStem, scStatus startswith "2", 8) by Computer, cIP, ${HOUR}
| where Missing >= 100 or array_length(Tools) > 0`, { agg: true, acct: '', ind: 'coalesce(strcat_array(Tools, ", "), "path scan")', info: K`strcat(Missing, " paths not found, found: ", strcat_array(Found, ", "))` }),
]);
H('web-new-page', 'Web and network', 'Script page nobody used before', 'Persistence', 'A web shell shows up as a script page that only one or two addresses ever call.', 'New releases of the website.',
  /web ?shell|file upload|SharePoint|\bIIS\b/i, [
  L('W3CIISLog', 'New script page called by one or two addresses', 'T1505.003', '=iff(Posts == N, 1, 2)', K`
| where csUriStem matches regex @"(?i)\.(aspx|ashx|asmx|asp|php|jsp|jspx|cfm)$" and scStatus startswith "2"
| extend Page = tolower(csUriStem)
| summarize ${AGG}, IPs = dcount(cIP), Posts = countif(csMethod == "POST"), UA = take_any(csUserAgent), cIP = take_any(cIP) by Computer, Page
| where IPs <= 2 and Posts > 0
| join kind=leftanti (W3CIISLog | where ${BEFORE} | where scStatus startswith "2" | distinct Computer, Page = tolower(csUriStem)) on Computer, Page`, { hunt: true, agg: true, acct: '', ind: 'Page', info: K`strcat(Posts, " POST of ", N, " requests from ", IPs, " address(es) | ", UA)` }),
]);
H('public-logon', 'Web and network', 'Remote access open to the internet', 'Initial Access', 'RDP, SMB, WinRM or SSH reachable from the internet is found by scanners within hours.', 'A documented jump host.',
  /exposed RDP|internet-exposed|internet-facing|RDP (?:brute|access)|initial access broker/i, [
  L('DeviceLogonEvents', 'Successful Windows logon from the internet', 'T1133', 1, K`| where ActionType == "LogonSuccess" and LogonType in ("RemoteInteractive", "Network") and RemoteIPType == "Public"`),
  L('DeviceNetworkEvents', 'Admin port accepted a connection from the internet', 'T1133', 2, K`| where ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public" and LocalPort in (22, 135, 139, 445, 1433, 3306, 3389, 5900, 5985, 5986)`, { ind: 'strcat("port ", LocalPort)', info: K`strcat(InitiatingProcessFileName, " port ", LocalPort, " from ", RemoteIP)` }),
  L('CommonSecurityLog', 'Firewall let the internet reach an admin port', 'T1133', 2, K`
| where DestinationPort in (22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 27017, 2375, 10250) and DeviceAction in~ ${ALLOWED} and ReceivedBytes > 0
| where isPublic(SourceIP)
| summarize ${AGG}, Sources = dcount(SourceIP), SourceIP = take_any(SourceIP) by DestinationIP, DestinationPort`, { agg: true, need: ['isPublic'], host: 'DestinationIP', acct: '', ind: 'strcat("port ", DestinationPort)', info: K`strcat(Sources, " internet addresses reached ", DestinationIP, ":", DestinationPort)` }),
]);
H('fg-admin', 'Web and network', 'FortiGate administration from the internet', 'Initial Access', 'FortiGate admin access from a public address, or a sensitive setting changed: seen in every FortiOS zero-day wave.', 'An administrator working from home without VPN.',
  /Forti(?:net|gate|OS|Web|Manager|Proxy)|firewall (?:admin|management)|edge device/i, [
  L('CommonSecurityLog', '=case(Ok > 0, "FortiGate admin login from the internet", "FortiGate admin login attempts from the internet")', 'T1133', '=case(Ok > 0, 1, N >= 20, 2, 3)', K`
| where ${fgIds('0100', '32001', '32002', '32021')}
| extend Ip = ${FG_UI}, Who = coalesce(SourceUserName, DestinationUserName, ${fg('user')}), Good = DeviceEventClassID endswith "32001" | where isPublic(Ip)
| summarize ${AGG}, Ok = countif(Good), Users = make_set(Who, 10) by DeviceName, Ip`, { agg: true, need: ['isPublic'], host: 'DeviceName', acct: 'iff(array_length(Users) == 1, tostring(Users[0]), "")', ip: 'Ip', ind: '"admin login"', info: K`strcat(Ok, " logins and ", N - Ok, " failures | ", strcat_array(Users, ", "))` }),
  L('CommonSecurityLog', 'FortiGate: sensitive setting changed', '=iff(Path startswith "log.", "T1685", "T1098")', '=case(isPublic(Ip), 1, Path matches regex @"(?i)^(system\\.(admin|api-user)|user\\.local|log\\.)", 2, 3)', K`
| where ${fgIds('0100', '44545', '44546', '44547')}
| extend Path = ${fg('cfgpath')}, Object = ${fg('cfgobj')}, Change = ${fg('cfgattr')}, Ip = ${FG_UI}
| where Path matches regex @"(?i)^(system\.(admin|api-user|accprofile|automation|sso-admin)|user\.(local|group|saml|radius|ldap)|vpn\.ssl|log\.|firewall\.local-in-policy)"`, { need: ['isPublic'], acct: K`coalesce(SourceUserName, DestinationUserName, ${fg('user')})`, ip: 'Ip', ind: 'Path', info: K`strcat(Path, " ", Object, " ", DeviceAction, " | ", Change)` }),
]);
H('fg-vpn', 'Web and network', 'SSL VPN attack', 'Credential Access', 'VPN without MFA is the favourite way in for Akira, Qilin and others.', 'One user with a saved old password (few users, one country).',
  /SSL ?VPN|VPN (?:credential|brute|access|account|appliance|gateway)|Akira|SonicWall|GlobalProtect/i, [
  L('CommonSecurityLog', '=iff(Ok > 0, "SSL VPN brute force, then a login", "SSL VPN brute force")', 'T1110.003', '=iff(Ok > 0, 1, 2)', K`
| where ${fgIds('0101', '39424', '39947', '39426')}
| extend Bad = DeviceEventClassID endswith "39426", Ip = coalesce(${fg('remip')}, SourceIP), Who = tolower(coalesce(DestinationUserName, SourceUserName, ${fg('user')}))
| summarize ${SPAN}, N = countif(Bad), Users = dcountif(Who, Bad), FirstNo = minif(TimeGenerated, Bad), LastOk = maxif(TimeGenerated, not(Bad)), Got = make_set_if(Who, not(Bad), 10), Tried = make_set_if(Who, Bad, 10) by DeviceName, Ip, ${HOUR}
| where N >= 20 or Users >= 5
| extend Ok = iff(LastOk > FirstNo, array_length(Got), 0)`, { agg: true, host: 'DeviceName', acct: 'iff(Ok > 0, tostring(Got[0]), "")', ip: 'Ip', ind: 'strcat(Users, " accounts tried")', info: K`strcat(N, " failures | tried ", strcat_array(Tried, ", "), iff(Ok > 0, strcat(" | logged in: ", strcat_array(Got, ", ")), ""))` }),
  L('CommonSecurityLog', 'SSL VPN login from a new country', 'T1133', 2, K`
| where ${fgIds('0101', '39424', '39947')}
| extend Country = ${fg('srccountry')}, Ip = coalesce(${fg('remip')}, SourceIP), Who = tolower(coalesce(DestinationUserName, SourceUserName, ${fg('user')})) | where isnotempty(Country)
| join kind=leftanti (CommonSecurityLog | where ${BEFORE} | where ${fgIds('0101', '39424', '39947')} | extend Country = ${fg('srccountry')} | distinct Country) on Country`, { hunt: true, acct: 'Who', ip: 'Ip', ind: 'Country', info: K`strcat(Who, " from ", Country, " ", Ip)` }),
]);
H('ips-pass', 'Web and network', 'IPS saw an attack and let it through', 'Initial Access', 'The firewall recognised the attack but the policy only monitors.', 'Internal scanners.',
  /exploit(?:ed|ation)|actively exploited|zero-day|\bKEV\b/i, [
  L('CommonSecurityLog', 'IPS detected an attack without blocking it', 'T1190', K`=iff(AdditionalExtensions matches regex @"(?i)severity=""?(critical|high)", 1, 2)`, K`
| where DeviceVendor has "Fortinet" and AdditionalExtensions has_any ("attack", "FTNTFGTattack") and DeviceAction in~ ("detected", "pass_session", "pass", "monitored", "passthrough")
| extend Attack = ${fg('attack')} | where isnotempty(Attack)`, { host: 'coalesce(DestinationHostName, DestinationIP)', acct: '', ind: 'Attack', info: K`strcat(Attack, " | ", SourceIP, " > ", DestinationIP, ":", DestinationPort, " ", DeviceAction)` }),
]);
H('upload', 'Web and network', 'Very large upload', 'Exfiltration', 'More than 5 GB in a day from one internal machine to an internet address that never got that before.', 'Backup and cloud sync to a new address.',
  /exfiltrat|data theft|stole (?:\d|data|files)|terabytes|double extortion/i, [
  L('CommonSecurityLog', 'More than 5 GB sent to a new destination', 'T1048', 2, K`
| where SentBytes > 10000000 and DeviceEventClassID !in ("20", "0000000020")   // 20 = interim totals of long sessions
| where coalesce(ipv4_is_private(SourceIP), false) and isPublic(DestinationIP)
| summarize ${AGG}, Sent = sum(SentBytes), Name = take_any(DestinationHostName), Port = take_any(DestinationPort), SourceHostName = take_any(SourceHostName) by SourceIP, DestinationIP, Slot = bin(TimeGenerated, 1d)
| where Sent > 5000000000
| join kind=leftanti (CommonSecurityLog | where ${BEFORE} | where SentBytes > 10000000 | summarize Old = sum(SentBytes) by DestinationIP | where Old > 1000000000) on DestinationIP`, { hunt: true, agg: true, need: ['isPublic'], host: 'coalesce(SourceHostName, SourceIP)', acct: '', ip: 'DestinationIP', ind: 'coalesce(Name, DestinationIP)', info: K`strcat(round(Sent / 1e9, 1), " GB from ", SourceIP, " to ", DestinationIP, ":", Port)` }),
]);
const dnsTunnel = (t, host, pre, more) => L(t, 'Hundreds of long random names under one domain', 'T1071.004', 2, K`
| ${pre}
| extend Parts = split(Q, ".") | where array_length(Parts) >= 3 and strlen(Q) >= 45
| extend Parent = strcat_array(array_slice(Parts, iff(tostring(Parts[-2]) in ("com", "net", "org", "gov", "edu", "co"), -3, -2), -1), ".")
| where Parent !in ("in-addr.arpa", "ip6.arpa", "sophosxl.net", "mcafee.com", "akadns.net", "cloudfront.net", "amazonaws.com", "office.com", "microsoft.com", "windows.net", "trafficmanager.net", "akamaiedge.net", "googleapis.com", "e5.sk", "senderbase.org", "spamhaus.org", "barracudacentral.org", "azure.com", "office.net", "apple.com")
| summarize ${AGG}, Names = dcount(Q), Some = make_set(Q, 3) by ${host}, Parent, ${HOUR}
| where Names >= 150`, { agg: true, acct: '', ip: '', ind: 'Parent', info: K`strcat(Names, " different names: ", strcat_array(Some, ", "))`, ...more });
H('dns-tunnel', 'Web and network', 'DNS tunnelling', 'Command and Control', 'Data or C2 hidden in DNS names passes most firewalls.', 'Antivirus and mail-reputation lookups; the big ones are excluded.',
  /DNS (?:tunnel|exfil|TXT|over)|dnscat|iodine|Cobalt Strike/i, [
  dnsTunnel('DeviceEvents', 'DeviceName', 'where ActionType == "DnsQueryResponse" | extend Q = tolower(tostring(parse_json(tostring(AdditionalFields)).DnsQueryString))'),
  dnsTunnel('DnsEvents', 'ClientIP', 'where SubType == "LookupQuery" | extend Q = tolower(Name)'),
]);

// ═════════════════════════════ THREAT INTELLIGENCE
H('ti-table', 'Threat intelligence', 'Match with your own threat-intel table', 'Command and Control', 'Every active indicator you already have in Sentinel (confidence 50+), checked against network, DNS, sign-in and file logs.', 'Shared hosting addresses in low-quality feeds.',
  /threat intelligence|indicators of compromise|\bIOCs?\b/i, [
  L('CommonSecurityLog', 'Firewall allowed traffic to a known bad address', 'T1071', 1, K`| where DeviceAction in~ ${ALLOWED} | lookup kind=inner tiIPs on $left.DestinationIP == $right.Ioc`, { need: ['tiNow'], host: 'coalesce(SourceHostName, SourceIP)', ip: 'DestinationIP', ind: 'DestinationIP', info: K`strcat(Threat, " | ", SourceIP, " > ", DestinationIP, ":", DestinationPort, " ", DeviceAction)` }),
  L('DeviceNetworkEvents', 'Endpoint connected to a known bad address', 'T1071', 1, K`| where ActionType != "ConnectionFailed" | lookup kind=inner tiIPs on $left.RemoteIP == $right.Ioc`, { need: ['tiNow'], ind: 'RemoteIP', info: K`strcat(Threat, " | ", InitiatingProcessFileName, " > ", RemoteIP, ":", RemotePort)` }),
  L('DeviceNetworkEvents', 'Endpoint connected to a known bad site', 'T1071.001', 1, K`| where isnotempty(RemoteUrl) | extend Site = tolower(tostring(split(replace_regex(RemoteUrl, @"^\w+://", ""), "/")[0])) | lookup kind=inner tiHosts on $left.Site == $right.Ioc`, { need: ['tiNow'], ind: 'Site', info: K`strcat(Threat, " | ", InitiatingProcessFileName, " > ", RemoteUrl)` }),
  L('SigninLogs', 'Successful sign-in from a known bad address', 'T1078.004', 1, K`| where ResultType == "0" | lookup kind=inner tiIPs on $left.IPAddress == $right.Ioc`, { need: ['tiNow'], info: K`strcat(Threat, " | ", AppDisplayName, " | ", UserAgent)` }),
  L('DeviceProcessEvents', 'Known bad file was executed', 'T1204.002', 1, K`| where isnotempty(SHA256) | lookup kind=inner tiHashes on $left.SHA256 == $right.Ioc`, { need: ['tiNow'], ind: 'SHA256', info: K`strcat(Threat, " | ", FolderPath, " | ", ProcessCommandLine)` }),
]);

// ═════════════════════════════ AI
H('ai-malware', 'AI', 'Malware that asks an AI', 'Command and Control', 'New malware sends prompts to an AI service to write its commands (PromptLock, LameHug and others).', 'Developers testing an API with curl or PowerShell.',
  /AI[- ](?:powered|driven|enabled|generated|assisted)|\bLLM\b|PromptLock|LameHug|PromptFlux/i, [
  L('DeviceNetworkEvents', 'Script tool or temp program called an AI service', 'T1102', '=iff(InitiatingProcessFileName in~ ("curl.exe", "powershell.exe", "pwsh.exe", "cmd.exe"), 2, 1)', K`
| where RemoteUrl has_any (llmApis) and not(InitiatingProcessFileName in~ (browsers))
| where InitiatingProcessFileName in~ (lolbins) or InitiatingProcessFolderPath has_any (@"\Temp\", @"\Downloads\", @"\Users\Public\", @"\ProgramData\", @"\PerfLogs\") or InitiatingProcessFolderPath startswith "/tmp/" or InitiatingProcessFolderPath startswith "/dev/shm/"`, { need: ['llmApis', 'browsers', 'lolbins'] }),
]);
H('ai-agent', 'AI', 'AI agent ran something dangerous', 'Execution', 'A poisoned web page, file or tool can make a coding agent run an attacker command.', 'Developers who really asked for it.',
  /AI agent|agentic|\bMCP\b|Claude Code|Codex|Copilot|Cursor|coding assistant|prompt injection/i, [
  L('DeviceProcessEvents', 'AI agent started a dangerous command', 'T1059', 1, K`
| where InitiatingProcessCommandLine has_any (agentProcs) or InitiatingProcessFileName has_any (agentProcs) or InitiatingProcessParentFileName has_any (agentProcs)
| where ProcessCommandLine matches regex @"(?i)(\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40}|download(string|file)|\|\s*(iex|(ba|z)?sh)\b|frombase64|base64\s+(-d|--decode)|/dev/tcp/|add-mppreference|\breg(\.exe)?""?\s+add\s.*\\run|schtasks.*/create|net1?(\.exe)?""?\s+user\s.*/add|vssadmin|curl\s.*(-d|--data\S*|-F|-T)\s.*(\.env|id_rsa|credentials|token))"`, { need: ['agentProcs'] }),
  L('DeviceFileEvents', 'AI agent changed a credential file', 'T1552.001', 2, K`| where InitiatingProcessCommandLine has_any (agentProcs) and ActionType in ("FileModified", "FileCreated") and FolderPath has_any (@"\.ssh\", @"\.aws\", @"\.azure\", @"\.kube\", "/.ssh/", "/.aws/", "/.azure/", "/.kube/")`, { need: ['agentProcs'] }),
]);
H('ai-injection', 'AI', 'Prompt injection against your apps', 'Initial Access', 'Someone tries to make your chatbot or Copilot ignore its rules.', 'Curious users.',
  /prompt[- ]injection|jailbreak|system prompt|EchoLeak|lethal trifecta/i, [
  L('W3CIISLog', 'Prompt-injection text sent to IIS', 'T1190', 2, K`| where csUriQuery matches regex piWords or csUserAgent matches regex piWords`, { need: ['piWords'], ind: '"prompt injection"' }),
  L('CloudflareV2_CL', 'Prompt-injection text sent through Cloudflare', 'T1190', 2, K`| where ClientRequestURI matches regex piWords or ClientRequestUserAgent matches regex piWords`, { need: ['piWords'], ind: '"prompt injection"' }),
  L('SecurityAlert', 'Microsoft alert about an attack on an AI app', 'T1190', 1, K`| where ProductName !in ("Azure Sentinel", "Microsoft Sentinel") and (AlertType startswith "AI." or AlertName has_any ("Jailbreak", "prompt injection", "AI model", "AI application", "AI agent", "wallet abuse"))`),
]);
H('ai-exposed', 'AI', 'AI server reachable from outside', 'Initial Access', 'Ollama, ComfyUI, Ray and Gradio have no login by default.', 'A test server behind a login proxy.',
  /Ollama|ComfyUI|Gradio|\bRay\b|vLLM|Langflow|Open WebUI|exposed AI|model server|MLflow/i, [
  L('CommonSecurityLog', 'Internet reached an AI service port', 'T1133', '=iff(DestinationPort in (11434, 8265, 8188), 1, 2)', K`| where DestinationPort in (11434, 7860, 8188, 8265, 6333, 19530, 1234, 5001) and DeviceAction in~ ${ALLOWED} and ReceivedBytes > 0 and isPublic(SourceIP)`, { need: ['isPublic'], host: 'DestinationIP', acct: '', ind: 'strcat("port ", DestinationPort)' }),
  L('DeviceNetworkEvents', 'Local AI server answered another machine', 'T1133', '=iff(RemoteIPType == "Public", 1, 3)', K`| where ActionType == "InboundConnectionAccepted" and LocalPort in (11434, 1234, 8188, 7860) and RemoteIP !in ("127.0.0.1", "::1") and RemoteIPType != "Loopback"`, { ind: 'strcat("port ", LocalPort)', info: K`strcat(InitiatingProcessFileName, " port ", LocalPort, " from ", RemoteIP)` }),
]);
H('ai-shadow', 'AI', 'Unapproved AI use', 'Exfiltration', 'Company data pasted into AI services nobody approved.', 'Approved AI pilots.',
  /shadow AI|data leak.{0,40}(?:AI|ChatGPT)|DeepSeek|generative AI/i, [
  L('CloudAppEvents', 'Heavy use of an outside AI app', 'T1567', '=iff(Application has "DeepSeek", 2, 3)', K`
| where Application has_any ("ChatGPT", "OpenAI", "Claude", "Gemini", "DeepSeek", "Perplexity", "Grok") 
| summarize ${AGG}, Actions = make_set(ActionType, 5), IPAddress = take_any(IPAddress) by AccountDisplayName, AccountId, Application, Slot = bin(TimeGenerated, 1d)
| where N > 200 or Application has "DeepSeek"`, { agg: true, info: K`strcat(N, " actions in a day | ", strcat_array(Actions, ", "))` }),
  L('CommonSecurityLog', 'Internal machine calls AI services all day', 'T1567', 3, K`
| where RequestURL has_any (llmApis) or DestinationHostName has_any (llmApis)
| extend Site = coalesce(DestinationHostName, tostring(split(replace_regex(RequestURL, @"^\w+://", ""), "/")[0]))
| summarize ${AGG}, Sent = sum(SentBytes), SourceHostName = take_any(SourceHostName), DestinationIP = take_any(DestinationIP) by SourceIP, Site, Slot = bin(TimeGenerated, 1d)
| where N > 200 or Sent > 50000000`, { agg: true, need: ['llmApis'], host: 'coalesce(SourceHostName, SourceIP)', acct: '', ip: 'DestinationIP', ind: 'Site', info: K`strcat(N, " connections, ", round(Sent / 1e6, 1), " MB sent")` }),
]);
H('ai-phish', 'AI', 'Phishing that uses an AI brand', 'Initial Access', 'Fake ChatGPT, Copilot or Claude mails are a current lure.', 'Newsletters about AI.',
  /fake (?:ChatGPT|AI|Copilot|Claude|Gemini)|AI[- ]themed|deepfake|AI brand/i, [
  L('EmailEvents', 'AI-brand mail that failed a check or was rated bad', 'T1566', '=iff(DeliveryAction == "Delivered", 1, 3)', K`
| where EmailDirection == "Inbound" and Subject has_any ("ChatGPT", "OpenAI", "Copilot", "Gemini", "Claude", "DeepSeek", "Grok", "Perplexity")
| where not(SenderFromDomain has_any ("openai.com", "microsoft.com", "google.com", "anthropic.com", "claude.com", "deepseek.com", "x.ai", "perplexity.ai"))
| where isnotempty(ThreatTypes) or AuthenticationDetails matches regex @"(?i)(spf|dmarc)""?[:=]\s*""?fail"`),
]);
H('ai-keys', 'AI', 'AI or cloud key in a command line', 'Credential Access', 'Keys typed on a command line end up in logs and get stolen. The key is masked in the result.', 'Developers; still worth fixing.',
  /API keys?|leaked (?:key|secret|credential)s?|hard-?coded (?:key|secret|credential)s?|secrets? expos/i, [
  L('DeviceProcessEvents', '=strcat("Key in a command line: ", Provider)', 'T1552.001', 2, K`
| where ProcessCommandLine matches regex @"(sk-(proj-|ant-)?[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{35}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})"
| extend Key = extract(@"((?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{35}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}))", 1, ProcessCommandLine)
| extend Provider = case(Key startswith "sk-ant", "Anthropic", Key startswith "sk-", "OpenAI", Key startswith "AIza", "Google", Key startswith "hf_", "Hugging Face", Key startswith "gsk_", "Groq", Key startswith "AKIA", "AWS", Key startswith "gh", "GitHub", Key startswith "github", "GitHub", "xAI")`, { ind: K`strcat(substring(Key, 0, 7), "…", substring(Key, strlen(Key) - 4, 4))`, info: K`strcat(InitiatingProcessFileName, " > ", FileName, " (command line hidden because it contains a key)")` }),
]);
H('script-signin', 'AI', 'Sign-in by a script or attack agent', 'Initial Access', 'Attack kits and AI agents forget to change their user agent.', 'Your own automation; exclude its accounts.',
  /ARTEX|attack (?:framework|kit|agent)|axios|python-requests|headless|autonomous/i, [
  L('SigninLogs', 'Entra sign-in with a script user agent', 'T1078.004', '=case(UserAgent has "artex", 1, ResultType == "0", 2, 3)', K`| where UserAgent has_any ("artex", "auth-pentest", "axios", "python-requests", "python-httpx", "aiohttp", "Go-http-client", "node-fetch", "undici", "okhttp", "HeadlessChrome", "Playwright", "curl", "BAV2ROPC", "langchain", "openai-python", "anthropic-python")`, { ind: 'substring(UserAgent, 0, 60)' }),
  L('AuditLogs', 'Three or more accounts or apps created within a minute', 'T1136.003', 2, K`
| where OperationName in ("Add user", "Add service principal", "Add application") and Result =~ "success"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), New = tostring(TargetResources[0].displayName), Ip = tostring(InitiatedBy.user.ipAddress)
| where Actor !startswith "Microsoft" and Actor !has "Sync_"
| summarize ${AGG}, Created = dcount(New), Names = make_set(New, 10), Ip = take_any(Ip) by Actor, Slot = bin(TimeGenerated, 1m)
| where Created >= 3`, { agg: true, acct: 'Actor', ip: 'Ip', ind: '"bulk creation"', info: K`strcat(Created, " created: ", strcat_array(Names, ", "))` }),
]);

// ═════════════════════════════ selection
const BY_ID = new Map(HUNTS.map(h => [h.id, h]));
for (const h of HUNTS) {
  h.techs = uniq(h.legs.flatMap(l => String(l.tech).match(/T\d{4}(?:\.\d{3})?/g) || []));
  h.tables = uniq(h.legs.flatMap(l => [l.t, ...(l.also || [])]));
  h.live = h.legs.some(l => (l.need || []).some(n => n === 'torExits' || n === 'badDrivers'));
  h.huntOnly = h.legs.every(l => l.hunt);
}
const PACKS = [
  { id: 'daily', name: 'Daily sweep', why: 'High-confidence checks for the start of every shift.', ids: ['spray', 'mfa-fatigue', 'stolen-session', 'risky-signin', 'clicked-phish', 'clickfix', 'cred-dump', 'edr-tamper', 'ransomware', 'webshell', 'web-exploit', 'fg-admin', 'fg-vpn', 'ips-pass', 'log-cleared'] },
  { id: 'ransomware', name: 'Ransomware', why: 'From the first foothold to the ransom note.', ids: ['fg-vpn', 'public-logon', 'brute-windows', 'rmm', 'ad-recon', 'cred-dump', 'lateral', 'edr-tamper', 'vuln-driver', 'exfil', 'upload', 'ransomware', 'log-cleared'] },
  { id: 'phishing', name: 'Phishing and account takeover', why: 'From the click to the mailbox rule.', ids: ['clicked-phish', 'risky-attachment', 'qr-code', 'device-code', 'stolen-session', 'risky-signin', 'spray', 'mfa-fatigue', 'mfa-method', 'oauth-consent', 'mailbox-rules', 'teams-helpdesk', 'email-bomb'] },
  { id: 'web', name: 'Web server attack', why: 'Exploit request, web shell, what came after.', ids: ['web-exploit', 'web-sensitive', 'web-scan', 'web-new-page', 'webshell', 'ips-pass', 'eop'] },
  { id: 'edge', name: 'Firewall and VPN', why: 'The edge devices behind most big breaches.', ids: ['fg-admin', 'fg-vpn', 'ips-pass', 'public-logon', 'upload'] },
  { id: 'cloud', name: 'Entra ID and Azure', why: 'Identity and cloud control plane.', ids: ['spray', 'risky-signin', 'stolen-session', 'new-country', 'device-code', 'legacy-auth', 'tor', 'oauth-consent', 'app-credential', 'privileged-role', 'policy-change', 'mfa-method', 'mailbox-access', 'azure-control', 'mass-download'] },
  { id: 'ad', name: 'Active Directory', why: 'Domain takeover steps.', ids: ['kerberoast', 'dcsync', 'new-admin', 'ad-recon', 'cred-dump', 'lateral', 'brute-windows', 'log-cleared'] },
  { id: 'exfil', name: 'Data theft', why: 'Data on its way out.', ids: ['exfil', 'upload', 'mass-download', 'dns-tunnel', 'tunnel', 'mailbox-rules'] },
  { id: 'ai', name: 'AI threats', why: 'AI used by attackers, and attacks on your AI.', ids: ['ai-malware', 'ai-agent', 'ai-injection', 'ai-exposed', 'ai-phish', 'ai-keys', 'ai-shadow', 'script-signin'] },
];
const legsOf = ids => ids.flatMap(id => (BY_ID.get(id) || { legs: [] }).legs);
/** Any selection of library hunts → one query. */
function huntKql(ids, opt = {}, title = '') {
  const hs = ids.map(id => BY_ID.get(id)).filter(Boolean);
  if (!hs.length) return '';
  return assemble({ title: title || (hs.length === 1 ? `HUNT – ${hs[0].name}` : `THREAT HUNT – ${hs.length} hunts in one query`),
    notes: hs.length === 1 ? [hs[0].why, `Usual false positive: ${hs[0].fp}`] : [hs.map(h => h.name).join(', ')], legs: legsOf(ids), opt });
}

// ═════════════════════════════ CVE hunts
const CVE_OK = /^CVE-\d{4}-\d{4,7}$/;
const GENERIC_PRODUCT = new Set('windows server client enterprise professional standard edition plugin plugins theme multiple products product all versions version microsoft office linux kernel android apple google chrome adobe cisco oracle apache mozilla firefox software system systems security management manager web application applications online cloud platform service services data studio desktop mobile gateway controller appliance firewall router network networks agent portal open source project framework library node core base suite series module extension component device devices access control center connect remote mail email database http https rest json java javascript python wordpress wp for and the with'.split(' '));
/** Product words that also appear in IPS signature names (Vendor.Product.Something). Generic words would match everything, so they are dropped. */
function productWords(c) {
  const text = String(c.product || '').replace(/\([^)]*\)/g, ' ');
  return uniq(text.split(/[\s,/:;_-]+/).map(w => w.replace(/[^\w.]/g, '')).filter(w => /^[A-Za-z][\w.]{3,}$/.test(w) && !GENERIC_PRODUCT.has(w.toLowerCase()) && !/^v?\d/.test(w))).slice(0, 4);
}
/** Request paths too common to mean anything. */
const COMMON_PATH = /^\/(?:|index\.\w+|login(?:\.\w+)?|logon|signin|admin(?:istrator)?\/?|api\/?|home|robots\.txt|favicon\.ico|wp-login\.php|wp-admin\/?|wp-admin\/admin-ajax\.php|xmlrpc\.php|readme\.(?:txt|html)|users?\/?|search|upload(?:s)?\/?|console\/?|graphql|v1\/?|health|status|version|default\.aspx|cgi-bin\/?)$/i;
function cleanPaths(paths) {
  return uniq((paths || []).map(p => String(p).split(/[?#]/)[0].replace(/\/{2,}/g, '/').replace(/[^\w\-./~%@:+()=,;!$&*]/g, '')).filter(p => p.startsWith('/') && p.length >= 6 && p.length <= 160 && !COMMON_PATH.test(p) && /[A-Za-z]{3}/.test(p)));
}
const cvePick = text => `tostring(cves[toint(has_any_index(${text}, cves))])`;
/** Legs for one or many CVEs. The query must define `cves`; `paths` / `words` add exploitPaths / productWords. */
function cveLegs({ paths = [], words = [] } = {}) {
  const out = [
    L('CommonSecurityLog', '=iff(Stopped, "Firewall blocked an attack on this CVE", "Firewall saw an attack on this CVE and let it pass")', 'T1190', '=iff(Stopped, 3, 1)', K`
| where AdditionalExtensions has_any (cves) or Activity has_any (cves) or Message has_any (cves)
| extend Cve = ${cvePick('strcat(Activity, " ", Message, " ", AdditionalExtensions)')}, Stopped = DeviceAction has_any ${BLOCKED}`, { host: 'coalesce(DestinationHostName, DestinationIP, DeviceName)', acct: '', ind: 'Cve' }),
    L('SecurityAlert', 'A security alert names this CVE', 'T1190', 1, K`
| where AlertName has_any (cves) or Description has_any (cves) or ExtendedProperties has_any (cves) or Entities has_any (cves)
| extend Cve = ${cvePick('strcat(AlertName, " ", Description, " ", ExtendedProperties, " ", Entities)')}`, { hunt: true, ind: 'Cve' }),
    L('DeviceTvmSoftwareVulnerabilities', 'Machine is still vulnerable (runs in the Defender portal)', 'T1190', 2, '| where CveId in (cves)', { noTime: true, hunt: true, host: 'DeviceName', ind: 'CveId', info: K`strcat(SoftwareVendor, " ", SoftwareName, " ", SoftwareVersion, " | fix: ", RecommendedSecurityUpdate)` }),
    L('DeviceEvents', 'Defender event names this CVE', 'T1203', 1, K`| where AdditionalFields has_any (cves)`, { ind: cvePick('tostring(AdditionalFields)') }),
    L('Syslog', 'Linux, IDS or appliance log names this CVE', 'T1190', 2, '| where SyslogMessage has_any (cves)', { ind: cvePick('SyslogMessage') }),
    L('CloudflareV2_CL', '=iff(EdgeResponseStatus < 400, "Cloudflare rule for this CVE matched, request was answered", "Cloudflare rule for this CVE blocked a request")', 'T1190', '=iff(EdgeResponseStatus < 400, 1, 3)', K`
| extend Rule = strcat(tostring(column_ifexists("SecurityRuleDescription", "")), " ", tostring(column_ifexists("WAFRuleMessage", ""))) | where Rule has_any (cves)`, { ind: cvePick('Rule') }),
    L('AzureDiagnostics', 'Azure WAF rule for this CVE matched', 'T1190', '=iff(Act has "Block", 3, 1)', K`
| where Category in ("ApplicationGatewayFirewallLog", "FrontDoorWebApplicationFirewallLog", "FrontdoorWebApplicationFirewallLog")
| extend Msg = strcat(tostring(column_ifexists("Message", "")), " ", tostring(column_ifexists("details_message_s", "")), " ", tostring(column_ifexists("ruleName_s", ""))), Act = tostring(column_ifexists("action_s", "")) | where Msg has_any (cves)`, { host: 'Resource', ip: 'tostring(column_ifexists("clientIp_s", ""))', ind: cvePick('Msg'), info: K`strcat(Act, " ", tostring(column_ifexists("requestUri_s", "")), " | ", Msg)` }),
  ];
  if (words.length) out.push(L('CommonSecurityLog', '=iff(Stopped, "IPS blocked an attack on this product", "IPS saw an attack on this product and let it pass")', 'T1190', '=iff(Stopped, 3, 1)', K`
| where DeviceVendor has "Fortinet" and AdditionalExtensions has_any ("attack", "FTNTFGTattack") and AdditionalExtensions has_any (productWords)
| extend Attack = ${fg('attack')} | where Attack has_any (productWords) | extend Stopped = DeviceAction has_any ${BLOCKED}`, { host: 'coalesce(DestinationHostName, DestinationIP)', acct: '', ind: 'Attack', info: K`strcat(Attack, " | ", SourceIP, " > ", DestinationIP, ":", DestinationPort, " ", DeviceAction)` }));
  if (paths.length) out.push(
    L('W3CIISLog', '=iff(scStatus startswith "4", "Someone tried a known exploit path (rejected)", "Known exploit path was answered by IIS")', 'T1190', '=case(scStatus startswith "4", 3, csMethod != "GET", 1, 2)', '| where csUriStem has_any (exploitPaths)'),
    L('CloudflareV2_CL', '=iff(EdgeResponseStatus >= 400, "Someone tried a known exploit path (rejected)", "Known exploit path was answered through Cloudflare")', 'T1190', '=case(EdgeResponseStatus >= 400, 3, ClientRequestMethod != "GET", 1, 2)', '| where ClientRequestURI has_any (exploitPaths)'),
    L('CommonSecurityLog', 'Firewall saw a request to a known exploit path', 'T1190', `=iff(DeviceAction has_any ${BLOCKED}, 3, 2)`, '| where RequestURL has_any (exploitPaths)', { host: 'coalesce(DestinationHostName, DestinationIP)', acct: '', ind: 'RequestURL' }));
  return out;
}
/** What exploitation looks like afterwards, by kind of product. */
const FAMILY = { web: ['webshell'], edge: ['fg-admin'], office: ['office-child'], browser: ['office-child'], eop: ['eop'], rmm: ['rmm'], linux: ['linux'], ai: ['ai-exposed'] };
const cveLets = (cves, { paths = [], words = [] } = {}) => [`let cves = ${wrapList(cves)};`, words.length && `let productWords = ${list(words)};   // names used in IPS signatures`,
  paths.length && `let exploitPaths = ${wrapList(paths)};   // request paths from public exploit checks (Nuclei)`];
function cveKql(c, opt = {}) {
  if (!CVE_OK.test(c.cve)) return '';
  const x = { paths: cleanPaths(c.paths).slice(0, 40), words: productWords(c) }, fams = c.families || [];
  return assemble({ title: `${c.cve} – ${`${c.vendor || ''} ${c.product || ''}`.trim() || 'see description'} | CVSS ${c.cvss ?? 'n/a'} | KEV ${c.kev ? 'YES' : 'no'} | EPSS ${c.epss != null ? (c.epss * 100).toFixed(1) + '%' : 'n/a'}`,
    notes: [`Looks for: logs that name the CVE, vulnerable machines${x.paths.length ? `, ${x.paths.length} known exploit path${x.paths.length > 1 ? 's' : ''}` : ''}${x.words.length ? `, IPS hits on ${x.words.join(' / ')}` : ''}${fams.length ? `, and what follows a successful attack (${fams.join(', ')})` : ''}.`],
    lets: cveLets([c.cve], x), legs: [...cveLegs(x), ...legsOf(uniq(fams.flatMap(f => FAMILY[f] || [])))], opt });
}

// ═════════════════════════════ actor / malware / keyword hunts
/** Names that are ordinary words: only trusted next to a malware word. */
const PLAIN_WORDS = new Set('play nova chaos everest global embargo apos lynx fog kraken beast termite nitrogen warlock medusa cactus devman sarcoma crypto safe dark blackout arcus bert interlock lapsus vidar havoc sliver turla bitter patchwork callisto void silent money anubis cicada sable tiger dragon hunters termite rhysida spider the gentlemen gentlemen direwolf crimson akira'.split(' ').filter(w => !['rhysida', 'turla', 'lapsus', 'vidar', 'akira', 'the'].includes(w)));
const MAL_WORDS = '("ransomware", "malware", "trojan", "stealer", "backdoor", "threat actor", "botnet", "loader", "RAT", "HackTool")';
const KIND_HUNTS = { ransomware: ['ransomware', 'edr-tamper', 'exfil'], malware: ['clickfix', 'infostealer'], crime: ['stolen-session', 'mfa-method'], apt: [] };
const ACTOR_TABLES = new Set(['DeviceNetworkEvents', 'DeviceEvents', 'DeviceProcessEvents', 'DeviceFileEvents', 'CommonSecurityLog', 'SigninLogs', 'EmailEvents', 'DnsEvents']);
function actorKql(word, meta = {}, opt = {}) {
  const w = String(word || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 100);
  if (w.length < 3) throw new Error('Bad keyword');
  const plain = PLAIN_WORDS.has(w.toLowerCase()), near = plain ? ` and strcat(AlertName, " ", Description) has_any ${MAL_WORDS}` : '';
  const cves = (meta.cves || []).filter(c => CVE_OK.test(c)).slice(0, 50);
  const plan = iocPlan(meta.iocs || {}), l = plan.lists;
  const tagged = key => `toscalar(kwIoc | where ${key} | summarize make_set(V, 5000))`, both = (a, key) => (a.length ? `array_concat(${wrapList(a)}, ${tagged(key)})` : tagged(key));
  const flags = { ip: true, range: !!l.ranges.length, dom: true, url: !!l.urls.length, ua: !!l.uas.length, mail: !!l.mails.length, sha256: true, sha1: true, md5: true, many: true };
  const src = { ips: both(l.ips, 'ObservableKey has "ipv4"'), ranges: wrapList(l.ranges), domains: both(l.domains, 'ObservableKey has_any ("domain", "url")'), urls: wrapList(l.urls), hashes: both(l.hashes, 'ObservableKey has "file"'), uas: wrapList(l.uas), mails: wrapList(l.mails) };
  const lets = [`let kw = ${q(w)};`, K`let kwIoc = materialize(union isfuzzy=true (datatable(ObservableKey:string, V:string)[]),
  (ThreatIntelIndicators | where TimeGenerated > ago(30d) | where Data has kw | summarize arg_max(TimeGenerated, *) by Id | where IsActive == true and Revoked == false and IsDeleted == false
   | project ObservableKey, V = iff(ObservableKey has "url", tostring(parse_url(tolower(trim(" ", ObservableValue))).Host), tolower(trim(" ", ObservableValue)))));   // your own indicators tagged with the name`,
    ...iocLets(src, flags), ...(cves.length ? cveLets(cves) : [])];
  const legs = [
    L('SecurityAlert', 'A security alert names it', 'T1204', 1, `| where (AlertName has kw or Description has kw or Entities has kw or ExtendedProperties has kw)${near}`, { hunt: true }),
    L('SecurityIncident', 'An incident names it', 'T1204', 1, `| where Title has kw or Description has kw | summarize arg_max(TimeGenerated, *) by IncidentNumber${plain ? `\n| where strcat(Title, " ", Description) has_any ${MAL_WORDS}` : ''}`, { hunt: true, host: 'strcat("Incident ", IncidentNumber)', ind: 'Title', info: K`strcat(Title, " | ", Status, " | ", Severity)` }),
    L('DeviceEvents', 'Defender antivirus found it', 'T1204.002', 1, `| where ActionType startswith "Antivirus" and AdditionalFields has kw`, { ind: 'FileName', info: K`strcat(tostring(parse_json(tostring(AdditionalFields)).ThreatName), " | ", FolderPath, " ", FileName)` }),
    ...iocLegs(flags).filter(x => ACTOR_TABLES.has(x.t)),
    ...(cves.length ? cveLegs().filter(x => ['CommonSecurityLog', 'SecurityAlert', 'DeviceTvmSoftwareVulnerabilities'].includes(x.t)) : []),
    ...(!plain && /^[\w.\-]{5,}$/.test(w) ? [L('DeviceProcessEvents', 'A process or command line contains the name', 'T1059', 2, '| where FileName has kw or ProcessCommandLine has kw or ProcessVersionInfoProductName has kw')] : []),
    ...(plain ? [] : [L('EmailEvents', 'E-mail subject contains the name (lure check)', 'T1566', 4, '| where EmailDirection == "Inbound" and Subject has kw', { hunt: true })]),
    ...legsOf(KIND_HUNTS[meta.kind] || []),
  ];
  const pub = Object.values(l).reduce((a, v) => a + v.length, 0);
  return assemble({ title: meta.kind ? `THREAT ACTOR / FAMILY – ${w} (${meta.kind}${meta.origin ? ', ' + meta.origin : ''})` : `KEYWORD HUNT – ${w}`,
    notes: [`${pub} published IOCs, ${cves.length} CVEs, plus every indicator in your own TI table tagged with the name.`, plain ? `"${w}" is also an ordinary word, so alerts only count next to a malware word.` : '', ...(meta.urls || []).slice(0, 5)], lets, legs, opt });
}

// ═════════════════════════════ hunt-everything, daily report, AI
function mergeIocLists(items, max = 1500) {
  const all = {};
  for (const it of items) for (const [k, v] of Object.entries(it.iocs || {})) { const s = all[k] = all[k] || new Set(); for (const x of v) if (s.size < max) s.add(x); }
  return Object.fromEntries(Object.entries(all).map(([k, s]) => [k, [...s]]));
}
const hotPaths = cves => cleanPaths(cves.flatMap(c => (c.paths || []).slice(0, 6))).slice(0, 80);
/** Every IOC published in the feed + every P1/P2 CVE (names in logs, vulnerable machines, exploit paths). */
function huntAllKql(items, cves, opt = {}, title = 'HUNT EVERYTHING TRENDING', extra = { lets: [], legs: [], notes: [] }) {
  const p = iocParts(mergeIocLists(items)), hot = cves.filter(c => c.priority !== 'P3' && CVE_OK.test(c.cve)).slice(0, 120), paths = hotPaths(hot);
  const x = { paths };
  return assemble({ title, notes: [`${p.about || 'no published IOCs'}; ${hot.length} CVEs${paths.length ? ` with ${paths.length} exploit paths` : ''}.`, ...extra.notes],
    lets: [...p.lets, ...(hot.length ? cveLets(hot.map(c => c.cve), x) : []), ...extra.lets], legs: [...(hot.length ? cveLegs(x) : []), ...extra.legs, ...p.legs], opt });
}
/** Assets named in open attack-surface findings: IPs, public names, server names. */
function asmAssets(findings) {
  const text = findings.map(f => String(f.asset || '')).join(' ')
    .replace(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})((?:\s*[/,]\s*\.\d{1,3})+)/g, (m, pre, first, rest) => [pre + first, ...rest.match(/\d{1,3}/g).map(x => pre + x)].join(' ')); // 10.0.0.5 / .6 → both addresses
  return { ips: uniq(text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []), hosts: uniq(text.toLowerCase().match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/g) || []), names: uniq(text.match(/\b[A-Za-z]{2,}-[A-Za-z0-9-]*\d\b/g) || []) };
}
function asmParts(findings) {
  const a = asmAssets(findings);
  if (!a.ips.length && !a.hosts.length && !a.names.length) return { lets: [], legs: [], notes: [] };
  return { notes: [`Includes attacks on ${a.ips.length + a.hosts.length + a.names.length} exposed assets from the attack-surface list.`],
    lets: [`let asmIPs = ${wrapList(a.ips)};`, `let asmHosts = ${wrapList(a.hosts)};`, `let asmNames = ${wrapList(a.names)};`], legs: [
      L('CommonSecurityLog', '=iff(Stopped, "Exposed asset: attack blocked by the firewall", "Exposed asset: attack let through by the firewall")', 'T1190', '=iff(Stopped, 3, 1)', K`
| where DestinationIP in (asmIPs) or DestinationHostName in~ (asmHosts) or RequestURL has_any (asmHosts)
| where AdditionalExtensions has_any ("attack", "FTNTFGTattack") or DeviceEventCategory has_any ("ips", "anomaly", "waf") or Activity has_any ("ips", "anomaly", "waf")
| extend Attack = coalesce(${fg('attack')}, Activity), Stopped = DeviceAction has_any ${BLOCKED}`, { host: 'coalesce(DestinationHostName, DestinationIP)', acct: '', ind: 'Attack' }),
      L('W3CIISLog', '=strcat("Exposed asset: IIS answered ", Attack)', 'T1190', '=iff(Attack in ("XSS", "SQL injection", "Web shell parameter"), 2, 1)', K`
| where (Computer in~ (asmNames) or tostring(split(Computer, ".")[0]) in~ (asmNames) or tolower(csHost) in (asmHosts) or sIP in (asmIPs)) and (scStatus startswith "2" or scStatus startswith "5")
| extend U = strcat(csUriStem, iff(csUriQuery == "-", "", strcat("?", csUriQuery))) | where U matches regex urlHint
| extend Attack = webAttack(coalesce(url_decode(U), U)) | where isnotempty(Attack)`, { need: ['urlHint', 'webAttack'], ind: 'Attack' }),
      L('CloudflareV2_CL', 'Exposed asset: attack answered through Cloudflare', 'T1190', 2, K`
| where tolower(ClientRequestHost) in (asmHosts) and EdgeResponseStatus < 400 and ClientRequestURI matches regex urlHint
| extend Attack = webAttack(coalesce(url_decode(ClientRequestURI), ClientRequestURI)) | where isnotempty(Attack)`, { need: ['urlHint', 'webAttack'], ind: 'Attack' }),
      L('SecurityAlert', 'Exposed asset: security alert', 'T1190', 1, K`| where CompromisedEntity in~ (asmNames) or CompromisedEntity in~ (asmHosts) or Entities has_any (asmIPs) or Entities has_any (asmHosts) or Entities has_any (asmNames)`, { hunt: true }),
      L('DeviceNetworkEvents', 'Exposed asset accepts connections from the internet', 'T1133', 2, K`| where (DeviceName in~ (asmNames) or tostring(split(DeviceName, ".")[0]) in~ (asmNames) or LocalIP in (asmIPs)) and ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public"`, { ind: 'strcat("port ", LocalPort)', info: K`strcat(InitiatingProcessFileName, " port ", LocalPort, " from ", RemoteIP)` }),
    ] };
}
/** Daily report: advisory CVEs + IOCs of the chosen stories + attacker addresses + exposed assets. cves: ids or CVE objects (with paths). */
function reportKql({ items = [], cves = [], ips = [], asm = [] } = {}, opt = {}) {
  const map = new Map(cves.map(c => (typeof c === 'string' ? { cve: c.toUpperCase() } : c)).filter(c => CVE_OK.test(c.cve)).map(c => [c.cve, { ...c, priority: 'P1' }]));
  for (const f of asm) for (const c of KQL.extractCves(`${f.exposure || ''} ${f.notes || ''}`)) if (!map.has(c)) map.set(c, { cve: c, priority: 'P1' });
  return huntAllKql([...items, { iocs: { ips } }], [...map.values()], opt, 'DAILY REPORT HUNT – advisories, incidents, attacker addresses, exposed assets', asmParts(asm));
}
const aiKql = (opt = {}) => huntKql(PACKS.find(p => p.id === 'ai').ids, opt, 'AI THREAT HUNT – attacks that use AI and attacks on your AI');

/** Library hunts that fit a report: words in the title or summary count most, repeated words in the text a little. */
function matchHunts(title, summary = '', body = '') {
  const text = body.slice(0, 4000);
  return HUNTS.map(h => ({ id: h.id, w: (h.tags.test(title) ? 4 : 0) + (h.tags.test(summary) ? 3 : 0) + (text ? Math.min((text.match(new RegExp(h.tags.source, 'gi')) || []).length, 6) / 2 : 0) }))
    .filter(x => x.w >= 2).sort((a, b) => b.w - a.w).slice(0, 6).map(x => x.id);
}
/** One report → one hunt: its IOCs, its CVEs and the behaviour it describes. cveInfo: optional Map of CVE objects (paths, product). */
function storyKql(it, opt = {}, cveInfo = null) {
  const p = iocParts(it.iocs || {}), ids = uniq(it.cves || []).filter(c => CVE_OK.test(c)).slice(0, 60), known = ids.map(c => (cveInfo && cveInfo.get(c)) || { cve: c });
  const x = { paths: hotPaths(known), words: ids.length <= 3 ? uniq(known.flatMap(productWords)).slice(0, 6) : [] }, hunts = (it.hunts || []).filter(id => BY_ID.has(id)).slice(0, 4);
  if (!p.legs.length && !ids.length && !hunts.length) return '';
  return assemble({ title: `HUNT – ${it.source ? it.source + ': ' : ''}${it.title}`, notes: [it.link, `Looks for: ${[p.about, ids.length && `${ids.length} CVE${ids.length > 1 ? 's' : ''}`, ...hunts.map(id => BY_ID.get(id).name)].filter(Boolean).join(', ')}.`],
    lets: [...p.lets, ...(ids.length ? cveLets(ids, x) : [])], legs: [...p.legs, ...(ids.length ? cveLegs(x) : []), ...legsOf(hunts)], opt });
}

// ═════════════════════════════ what to hunt now
const RECAP = /weekly|recap|round-?up|newsletter|week in|patch tuesday/i;
/** Library hunts ranked by what the live reports are about. items: feed items ({title, summary, published, link, source, type}). */
function recommend(items, { now = Date.now(), max = 8 } = {}) {
  const out = [];
  for (const h of HUNTS) {
    let score = 0; const why = [];
    for (const it of items) {
      const inTitle = h.tags.test(it.title || ''), hit = inTitle || (it.hunts ? it.hunts.includes(h.id) : h.tags.test(it.summary || ''));
      if (!hit) continue;
      const days = Math.max(0, (now - it.published) / 864e5); if (days > 7) continue;
      const w = (inTitle ? 3 : 1) * (it.type === 'research' ? 1.6 : it.type === 'social' ? 0.5 : 1) * (RECAP.test(it.title || '') ? 0.4 : 1) * (1 - days / 9);
      score += w; why.push({ w, title: it.title, link: it.link, source: it.source, published: it.published });
    }
    if (why.length) out.push({ hunt: h, score: Math.round(score * 10) / 10, count: why.length, why: why.sort((a, b) => b.w - a.w).slice(0, 3) });
  }
  return out.sort((a, b) => b.score - a.score).slice(0, max);
}
/** Which of the tables used here exist in the workspace, and how big they are. */
const TABLES = uniq([...HUNTS.flatMap(h => h.tables), ...iocLegs({ ip: true, dom: true, url: true, sha256: true, sha1: true, md5: true, ua: true, mail: true }).map(l => l.t), 'DeviceTvmSoftwareVulnerabilities', 'AzureDiagnostics', 'SecurityIncident']).sort();
const tablesKql = () => `// WHICH OF THESE TABLES DO I HAVE? Run it once, copy the DataType column and paste it on the page.\nUsage\n| where TimeGenerated > ago(7d)\n| where DataType in (${TABLES.map(q).join(', ')})\n| summarize GB = round(sum(Quantity) / 1024, 2) by DataType\n| sort by GB desc`;

return { HUNTS, BY_ID, PACKS, TABLES, tablesKql, huntKql, legsOf, cveKql, cveLegs, cveLets, productWords, cleanPaths, actorKql, PLAIN_WORDS, huntAllKql, reportKql, asmAssets, aiKql, storyKql, matchHunts, recommend, mergeIocLists };
});
