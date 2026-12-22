// CodeSentinel's built-in defensive, single-line heuristics.
// Match functions return booleans; never copy matched source or credential values.
import {matchesCodePattern} from './lexical-guard.mjs';
const js = ['javascript'];
const py = ['python'];
const config = ['json','yaml','toml'];
const credentialLanguages = [...js,...py,...config];

const cwe = n => 'https://cwe.mitre.org/data/definitions/'+n+'.html';
const rx = pattern => line => matchesCodePattern(line,pattern);
const placeholder = value => /^(?:example|placeholder|test|fake|demo|dummy|sample|changeme|replace|your|redacted|<|\$\{|x{5,}|not[-_ ]?a[-_ ]?real)/i.test(value.trim());

function literalCredential(line) {
  // Deliberately narrow: do not try to infer arbitrary token formats.
  const m = line.match(/\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?password|password|jwt[_-]?secret)\b["']?\s*[:=]\s*(["'])([^"'\\\r\n]{8,256})\1(?=\s*(?:[,;}\])#]|\/\/|$))/i);
  return !!m && !placeholder(m[2]);
}

export const rules = [
  {
    id:'CS-TLS-001', languages:js, domain:'transport-security',
    title:'Global TLS certificate verification disabled',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:rx(/\bprocess\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']/),
    observation:'A global TLS verification override was detected.',
    impact:'If this statement executes, HTTPS certificate checks may be disabled for Node.js requests, weakening server identity verification.',
    recommendation:'Remove the insecure override; configure trusted certificate authorities or proper certificates instead.',
    verification:'Inspect the execution path and validate that an isolated client rejects invalid certificates.',
    references:[cwe(295)]
  },
  {
    id:'CS-TLS-002', languages:js, domain:'transport-security',
    title:'TLS rejection option set to false',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:rx(/\brejectUnauthorized\s*:\s*false\b/),
    observation:'A TLS-related option is explicitly disabled.',
    impact:'If this is passed to a TLS client, invalid peer certificates may be accepted.',
    recommendation:'Require certificate verification and configure the appropriate trust store.',
    verification:'Trace the options object to its network client and test invalid certificates in an isolated fixture.',
    references:[cwe(295)]
  },
  {
    id:'CS-TLS-003', languages:py, domain:'transport-security',
    title:'HTTP request disables certificate verification',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:rx(/\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request|Client|Session)\s*\([^#\r\n]*\bverify\s*=\s*False\b/),
    observation:'A recognized Python HTTP client call disables certificate verification.',
    impact:'The client may accept an untrusted certificate if this code runs.',
    recommendation:'Remove verify=False and use a trusted CA bundle if necessary.',
    verification:'Check which environment invokes the call; test rejection of invalid certificates without contacting external systems.',
    references:[cwe(295)]
  },
  {
    id:'CS-AUTH-001', languages:py, domain:'authentication',
    title:'JWT signature verification explicitly disabled',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:rx(/\bjwt\.decode\s*\([^#\r\n]*["']verify_signature["']\s*:\s*False\b/),
    observation:'A JWT decode call opts out of signature verification.',
    impact:'If decoded claims are trusted for authentication or authorization, unauthenticated claims may influence access decisions.',
    recommendation:'Validate signatures with trusted keys and explicitly enforce the intended algorithm and relevant claims before trusting the token.',
    verification:'Check whether a separate verified path exists; use synthetic tokens to test rejected invalid signatures and claims.',
    references:[cwe(347)]
  },
  {
    id:'CS-SECRET-001', languages:credentialLanguages, domain:'secret-management',
    title:'Potential hard-coded credential',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:literalCredential,
    observation:'A credential-like identifier is assigned a non-placeholder string literal; its value has been withheld.',
    impact:'If the literal is a real credential and the file is distributed, access to protected resources could be exposed.',
    recommendation:'Verify whether the value is real; replace real credentials with secret-manager or environment references and coordinate rotation/revocation.',
    verification:'Confirm with the resource owner using a redacted process; do not test or disclose the credential.',
    references:[cwe(798)]
  },
  {
    id:'CS-SQL-001', languages:js, domain:'data-access',
    title:'Interpolated SQL query passed to a database method',
    severity:'high', confidence:'low', priority:'P1', status:'suspected',
    match:rx(/\.\s*(?:query|execute|raw)\s*\(\s*\x60\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^\x60]*\$\{/i),
    observation:'A SQL-like template string with interpolation appears in a recognized query method.',
    impact:'If interpolated content is untrusted and the driver treats it as SQL syntax, query behavior may be altered.',
    recommendation:"Use the database driver's parameter binding for values and a strict allowlist for any dynamic identifiers.",
    verification:'Trace interpolated inputs and driver behavior; verify parameter binding with isolated synthetic test data.',
    references:[cwe(89)]
  },
  {
    id:'CS-SQL-002', languages:py, domain:'data-access',
    title:'Python formatted SQL passed to an execution method',
    severity:'high', confidence:'low', priority:'P1', status:'suspected',
    match:rx(/\.\s*(?:execute|executemany|query)\s*\(\s*f["']\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^#\r\n]*\{/i),
    observation:'A formatted SQL-like string is passed to an execution method.',
    impact:'If untrusted values are inserted into the query syntax, database access controls may be undermined.',
    recommendation:"Replace value interpolation with the database driver's parameter binding; allowlist dynamic identifiers.",
    verification:'Trace formatted values and inspect the database interface; add parameterized negative tests in a local fixture.',
    references:[cwe(89)]
  },
  {
    id:'CS-DES-001', languages:py, domain:'deserialization',
    title:'Unsafe YAML deserialization method',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:rx(/\byaml\.unsafe_load\s*\(|\byaml\.load\s*\([^#\r\n]*\bLoader\s*=\s*yaml\.(?:Loader|UnsafeLoader)\b/),
    observation:'A Python YAML load call selects an unsafe loading method.',
    impact:'If the loader receives untrusted documents, unintended object construction may be possible.',
    recommendation:'Use a safe loader and validate the resulting document against a schema.',
    verification:'Trace document sources and verify that only the necessary data types are accepted in isolated tests.',
    references:[cwe(502)]
  },
  {
    id:'CS-CMD-001', languages:py, domain:'process-execution',
    title:'Subprocess invocation enables a shell',
    severity:'medium', confidence:'low', priority:'P2', status:'suspected',
    match:rx(/\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^#\r\n]*\bshell\s*=\s*True\b/),
    observation:'A subprocess call explicitly enables shell interpretation.',
    impact:'If command construction includes untrusted inputs, unintended command interpretation may occur.',
    recommendation:'Prefer argument arrays with shell=False and validate allowed executable arguments.',
    verification:'Trace the command inputs and review whether shell interpretation is necessary; use harmless synthetic tests.',
    references:[cwe(78)]
  },
  {
    id:'CS-CFG-001', languages:py, domain:'configuration',
    title:'Python application debug configuration enabled',
    severity:'medium', confidence:'low', priority:'P2', status:'suspected',
    match:rx(/^\s*DEBUG\s*=\s*True\b|\bapp\.run\s*\([^#\r\n]*\bdebug\s*=\s*True\b/),
    observation:'A debug configuration is explicitly enabled.',
    impact:'If this setting reaches a deployed environment, internal diagnostics or development-only features could be exposed.',
    recommendation:'Separate development and deployment configuration and disable debug features outside isolated development.',
    verification:'Inspect deployment overrides and verify production-like configuration without relying on a live service.',
    references:[]
  },
  {
    id:'CS-CI-001', languages:['yaml'], domain:'supply-chain',
    title:'Workflow requests write-all permissions',
    severity:'info', confidence:'medium', priority:'P3', status:'informational',
    match:(line,rel)=>/^\.github\/workflows\/.+\.ya?ml$/i.test(rel) && /^\s*permissions\s*:\s*["']?write-all["']?(?:\s*(?:#.*)?$)/i.test(line),
    observation:'A GitHub Actions workflow requests broad write permissions.',
    impact:'Broad permissions may increase the impact of a compromised job; actual access depends on workflow context and platform policy.',
    recommendation:'Set the minimum explicit job/workflow permissions required by the workflow.',
    verification:'Review jobs, required token scopes, triggers and repository policies; no workflow was executed.',
    references:[]
  },
  {
    id:'CS-CFG-002', languages:['yaml'], domain:'infrastructure',
    title:'Container configuration enables privileged mode',
    severity:'high', confidence:'medium', priority:'P1', status:'suspected',
    match:(line,rel)=>/(?:^|\/)(?:docker-)?compose(?:[.-][^/]+)?\.ya?ml$/i.test(rel) && /^\s*privileged\s*:\s*true(?:\s*(?:#.*)?$)/i.test(line),
    observation:'A Compose configuration contains a privileged-mode setting.',
    impact:'A service created with this setting may receive excessive host-level capabilities.',
    recommendation:'Remove privileged mode and grant only explicitly required capabilities or device access.',
    verification:'Review the resolved service configuration and validate required functionality in an isolated environment.',
    references:[]
  }
];

export const supportedLanguages = new Set(rules.flatMap(rule=>rule.languages));
export const languageFor = filename => {
  const m = filename.toLowerCase().match(/\.([^.\/]+)$/);
  if (!m) return null;
  const ext=m[1];
  if (['js','cjs','mjs','jsx','ts','tsx','mts','cts'].includes(ext)) return 'javascript';
  if (['py','pyw'].includes(ext)) return 'python';
  if (ext==='json') return 'json';
  if (['yaml','yml'].includes(ext)) return 'yaml';
  if (ext==='toml') return 'toml';
  return null;
};

