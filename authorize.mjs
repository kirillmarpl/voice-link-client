// Однократный вход на компьютере владельца. Секреты идут по SSH, напрямую на сервер.
import { createServer } from "node:http"
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto"
import { execFileSync } from "node:child_process"
import { createInterface } from "node:readline/promises"

const host = process.env.VOICE_SSH
const key = process.env.VOICE_KEY
if (!host || !key || !process.stdin.isTTY) throw Error("Нужны терминал, VOICE_SSH и VOICE_KEY")
const ssh = (command, input) => execFileSync("ssh", ["-o", "BatchMode=yes", "-o",
  "StrictHostKeyChecking=yes", "-i", key, "--", host, command],
  { input, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"] }).trim()
const user = process.env.VOICE_USER || "voice-link"
if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(user)) throw Error("Invalid service user")
const stateDir = "/var/lib/" + user
const issuer = "https://auth.openai.com"
const resource = "https://api.openai.com/v1"
const scope = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
const random = () => randomBytes(32).toString("base64url")
const nonce = random(), state = random(), verifier = random()
const check = ok => { if (!ok) throw Error("Вход не подтверждён") }

async function read(url, options) {
  const r = await fetch(url, { ...options, signal: AbortSignal.timeout(15000), redirect: "error" })
  check(r.ok)
  return r.json()
}

async function login() {
  const { hostId, client, sub } = JSON.parse(ssh(`cd ${stateDir} && python3 -c '
import pathlib,json
a=pathlib.Path("account.json")
data=json.loads(a.read_text()) if a.exists() else {}
print(json.dumps(dict(hostId=pathlib.Path("host-id").read_text().strip(),
                      client=data.get("client_id"),sub=data.get("sub"))))'`))
  check(hostId.startsWith("urn:uuid:"))
  const app = createInterface({ input: process.stdin, output: process.stdout })
  const yes = await app.question("Continue with ChatGPT — использовать лимит подписки для Voice Link? [да/нет] ")
  app.close()
  if (yes.trim() !== "да") return
  const server = createServer()
  await new Promise((ok, fail) => server.once("error", fail).listen(0, "127.0.0.1", ok))
  const redirect = "http://127.0.0.1:" + server.address().port + "/auth/callback"
  const params = new URLSearchParams({
    client_id: client || "dynamic_agent_client", ext_agent_host_id: hostId,
    response_type: "code", redirect_uri: redirect, scope, resource, state, nonce,
    code_challenge_method: "S256", code_challenge: createHash("sha256").update(verifier).digest("base64url")
  })
  if (!client) params.set("agent_name_hint", "Voice Link")
  let timer, callback
  try {
    callback = await new Promise((ok, fail) => {
      timer = setTimeout(fail, 300000)
      server.on("request", (req, res) => {
        const url = new URL(req.url, redirect)
        if (req.method !== "GET" || url.pathname !== "/auth/callback" || url.searchParams.get("state") !== state) {
          res.writeHead(400).end()
          return
        }
        res.writeHead(200, {"Content-Type":"text/plain; charset=utf-8", "Cache-Control":"no-store",
          "Referrer-Policy":"no-referrer"}).end("Вернитесь в терминал. Вкладку можно закрыть.")
        ok(url.searchParams)
      })
      execFileSync("open", ["-a", "Google Chrome", issuer + "/api/accounts/authorize?" + params])
    })
  } finally {
    clearTimeout(timer)
    server.close()
  }
  check(!callback.has("error") && callback.get("code"))
  const id = callback.get("client_id") || client
  check(id && id !== "dynamic_agent_client" && (!client || id === client))
  const token = await read(issuer + "/api/accounts/oauth/token", { method:"POST",
    body:new URLSearchParams({ grant_type:"authorization_code", client_id:id, code:callback.get("code"),
      code_verifier:verifier, redirect_uri:redirect, resource }) })
  check(token.scope.split(" ").includes("chatgpt.tokens.use.direct") && token.refresh_token && token.access_token)
  const config = await read(issuer + "/.well-known/openid-configuration")
  check(config.issuer === issuer && new URL(config.jwks_uri).origin === issuer)
  const [h, p, sig] = token.id_token.split(".")
  const decode = s => JSON.parse(Buffer.from(s, "base64url"))
  const header = decode(h)
  const jwk = (await read(config.jwks_uri)).keys.find(k => k.kid === header.kid)
  check(jwk?.kty === "RSA" && header.alg === "RS256")
  check(verify("RSA-SHA256", Buffer.from(h+"."+p), createPublicKey({key:jwk,format:"jwk"}), Buffer.from(sig,"base64url")))
  const claims = decode(p)
  check(claims.iss === issuer && [claims.aud].flat().includes(id) && claims.exp > Date.now()/1000 &&
        claims.nonce === nonce && claims.sub && (!sub || claims.sub === sub) && token.expires_in > 0)
  const models = (await read(resource + "/models", {headers:{Authorization:"Bearer "+token.access_token}}))
    .models.filter(m => m.visibility === "list")
  check(models.length)
  const account = JSON.stringify({id_token:token.id_token, client_id:id, sub:claims.sub, scope:token.scope,
    access_token:token.access_token, refresh_token:token.refresh_token, expires_at:Date.now()/1000+token.expires_in})
  ssh(`set -e; cd ${stateDir}; umask 077; runuser -u ${user} -- sh -c 'cat >account.new && mv account.new account.json'`, account)
  console.log("Доступ подтверждён. Настройки лимита — https://chatgpt.com/settings/usage")
  models.forEach((m, i) => console.log(i + 1, m.display_name))
  const picker = createInterface({input:process.stdin, output:process.stdout})
  const model = models[Number(await picker.question("Номер модели для колонки: "))-1]
  picker.close()
  check(model && /^[a-zA-Z0-9._-]+$/.test(model.slug))
  ssh(`cd ${stateDir} && runuser -u ${user} -- sh -c 'umask 077; cat >model.new && mv model.new model'`, model.slug)
  console.log("Модель сохранена. Служба не запускалась.")
}
login().catch(() => { console.error("Настройка не завершена. Проверьте согласие и выбранный аккаунт."); process.exitCode = 1 })
