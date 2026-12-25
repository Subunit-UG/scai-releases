import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

const script = resolve("scripts/setup-auth-ci-databases.sh");
function fixture(mode, t) {
  const root = mkdtempSync(join(tmpdir(), "auth-ci-guard-"));
  t.after(() => rmSync(root, {recursive:true,force:true}));
  const source = join(root,"source"), bin = join(root,"bin");
  mkdirSync(join(source,"scripts/ci"),{recursive:true}); mkdirSync(bin);
  for (const helper of ["prepare-migration-fixture.ts","seed-legacy-upgrade.sql","run-proof-suite.sh"]) writeFileSync(join(source,"scripts/ci",helper),"");
  const marker=join(root,"psql-calls");
  writeFileSync(join(bin,"psql"), `#!/bin/sh\ncat >> "$AUTH_GUARD_MARKER"\n${mode === "error" ? "exit 42" : mode === "success" ? "echo f" : "echo t"}\n`,{mode:0o700});
  // Credential encoding is not relevant to the preflight rejection assertions.
  writeFileSync(join(bin,"bun"), "#!/bin/sh\nprintf fixture-password\n",{mode:0o700});
  const temp=join(root,"runner-temp"), jwtPrivate=join(root,"jwt-private.pem"), jwtPublic=join(root,"jwt-public.pem");
  mkdirSync(temp); writeFileSync(jwtPrivate,"private\n",{mode:0o600}); writeFileSync(jwtPublic,"public\n",{mode:0o600});
  return {root,source,marker,bin,temp,jwtPrivate,jwtPublic,env:{...process.env,PATH:bin+":"+process.env.PATH,PGHOST:"127.0.0.1",PGPORT:"5432",PGUSER:"postgres",PGPASSWORD:"fixture-password",AUTH_CI_PREFIX:"auth_ci_test0001",AUTH_GUARD_MARKER:marker,RUNNER_TEMP:temp,JWT_PRIVATE_KEY_PATH:jwtPrivate,JWT_PUBLIC_KEY_PATH:jwtPublic}};
}
for (const [name, override] of [["remote host",{PGHOST:"database.example.invalid"}],["invalid prefix",{AUTH_CI_PREFIX:"production"}],["invalid role",{PGUSER:"postgres;drop"}],
  ["missing JWT private key",{JWT_PRIVATE_KEY_PATH:""}],["relative JWT public key",{JWT_PUBLIC_KEY_PATH:"jwt-public.pem"}],["absent JWT private key",{JWT_PRIVATE_KEY_PATH:"/nonexistent/jwt-private.pem"}],
  ["env-file injection in JWT path",{JWT_PUBLIC_KEY_PATH:"/tmp/jwt.pem\nDATABASE_RUNTIME_URL=postgresql://other"}],["relative fixture temp",{RUNNER_TEMP:"runner-temp"}]] ) {
  test(`fixture rejects ${name} before contacting PostgreSQL`, (t) => {
    const f=fixture("collision",t); const result=spawnSync("bash",[script,f.source,join(f.root,"env")],{env:{...f.env,...override},encoding:"utf8"});
    assert.equal(result.status,64); assert.equal(existsSync(f.marker),false);
  });
}
test("symlinked JWT test key is rejected before contacting PostgreSQL",(t)=>{
  const f=fixture("collision",t); const link=join(f.root,"jwt-link.pem"); symlinkSync(f.jwtPrivate,link);
  const result=spawnSync("bash",[script,f.source,join(f.root,"env")],{env:{...f.env,JWT_PRIVATE_KEY_PATH:link},encoding:"utf8"});
  assert.equal(result.status,64); assert.equal(existsSync(f.marker),false);
});
test("existing fixture identities cannot be altered",(t)=>{
  const f=fixture("collision",t);const result=spawnSync("bash",[script,f.source,join(f.root,"env")],{env:f.env,encoding:"utf8"});
  assert.equal(result.status,70); assert.doesNotMatch(readFileSync(f.marker,"utf8"),/CREATE ROLE|ALTER ROLE|CREATE DATABASE/);
  assert.equal(existsSync(join(f.root,"env")),false);
});
test("failed collision query cannot fall through into provisioning",(t)=>{
  const f=fixture("error",t);const result=spawnSync("bash",[script,f.source,join(f.root,"env")],{env:f.env,encoding:"utf8"});
  assert.equal(result.status,42);assert.doesNotMatch(readFileSync(f.marker,"utf8"),/CREATE ROLE|ALTER ROLE|CREATE DATABASE/);
});

for (const present of ["migration", "helper"]) test(`native ${present}-only pair fails before PostgreSQL`,(t)=>{
 const f=fixture("success",t);mkdirSync(join(f.source,"migrations"));
 writeFileSync(present==="migration"?join(f.source,"migrations/059_native_execution.sql"):join(f.source,"scripts/ci/prepare-native-execution-fixture.ts"),"");
 const r=spawnSync("bash",[script,f.source,join(f.root,"env")],{env:f.env,encoding:"utf8"});assert.equal(r.status,65);assert.equal(existsSync(f.marker),false);
});
for(const native of [false,true]) test(`provisioning selects exact native source pair: ${native}`,(t)=>{
 const f=fixture("success",t);const calls=join(f.root,"bun-calls");
 writeFileSync(join(f.bin,"bun"), '#!/bin/sh\nif [ "$1" = "-e" ]; then printf fixture-password; else printf "%s|%s|%s|%s|%s\\n" "$DATABASE_MIGRATION_URL" "$DATABASE_MIGRATION_ROLE" "$DATABASE_OWNER_ROLE" "$DATABASE_RUNTIME_ROLE" "$*" >> "$AUTH_BUN_CALLS"; fi\n',{mode:0o700});
 if(native){mkdirSync(join(f.source,"migrations"));writeFileSync(join(f.source,"migrations/059_native_execution.sql"),"");writeFileSync(join(f.source,"scripts/ci/prepare-native-execution-fixture.ts"),"");}
 const r=spawnSync("bash",[script,f.source,join(f.root,"env")],{env:{...f.env,AUTH_BUN_CALLS:calls},encoding:"utf8"});assert.equal(r.status,0,r.stderr);
 const output=readFileSync(join(f.root,"env"),"utf8"), commands=readFileSync(calls,"utf8"),sql=readFileSync(f.marker,"utf8");
 const env=Object.fromEntries(output.trim().split("\n").map(line=>{const i=line.indexOf("=");return [line.slice(0,i),line.slice(i+1)];}));
 const admin=new URL(env.KONTO_TEAM_DB_URL),runtime=new URL(env.AUTH_CI_KONTO_TEAM_RUNTIME_URL);
 assert.equal(admin.host,"127.0.0.1:5432");assert.equal(admin.host,runtime.host);assert.equal(admin.pathname,"/auth_ci_test0001_konto_team");assert.equal(admin.pathname,runtime.pathname);
 assert.equal(admin.username,"postgres");assert.equal(runtime.username,env.DATABASE_RUNTIME_ROLE);assert.notEqual(runtime.username,env.DATABASE_OWNER_ROLE);assert.notEqual(runtime.username,env.DATABASE_MIGRATION_ROLE);
 assert.notEqual(admin.pathname,new URL(env.DATABASE_RUNTIME_URL).pathname);
 const migrations=commands.trim().split("\n").map(line=>line.split("|")).filter(([url])=>new URL(url).pathname===admin.pathname);
 assert.equal(migrations.length,1);const [url,migrator,owner,role,command]=migrations[0];
 assert.equal(new URL(url).username,migrator);assert.equal(migrator,env.DATABASE_MIGRATION_ROLE);assert.equal(owner,env.DATABASE_OWNER_ROLE);assert.equal(role,env.DATABASE_RUNTIME_ROLE);assert.equal(command,join(f.source,"src/cli/migrate.ts"));
 if(native){for(const kind of ["bridge","unbridged"])assert.ok(commands.includes(`prepare-native-execution-fixture.ts ${kind}`));for(const suffix of ["NATIVE_EXECUTION_RUNTIME_URL","NATIVE_EXECUTION_ADMIN_URL"])assert.ok(output.includes(`AUTH_CI_${suffix}=`));for(const kind of ["BRIDGE","UNBRIDGED"])for(const role of ["MIGRATION","ADMIN"])assert.ok(output.includes(`AUTH_NATIVE_EXECUTION_${kind}_${role}_URL=`));assert.equal((sql.match(/CREATE DATABASE/g)||[]).length,16);}
 else {assert.doesNotMatch(commands,/prepare-native-execution/);assert.doesNotMatch(output,/NATIVE_EXECUTION/);assert.equal((sql.match(/CREATE DATABASE/g)||[]).length,13);}
 // Billing probe: its own migrated database and a child env file with the runtime identity only.
 const appleAdmin=new URL(env.AUTH_APPLE_DB_ADMIN_URL);
 assert.equal(appleAdmin.host,"127.0.0.1:5432");assert.equal(appleAdmin.username,"postgres");assert.equal(appleAdmin.pathname,"/auth_ci_test0001_billing_apple");
 for(const [name,value] of Object.entries(env))if(name!=="AUTH_APPLE_DB_ADMIN_URL"&&/^postgres(?:ql)?:\/\//.test(value))assert.notEqual(new URL(value).pathname,appleAdmin.pathname,name);
 const appleMigrations=commands.trim().split("\n").map(line=>line.split("|")).filter(([url])=>new URL(url).pathname===appleAdmin.pathname);
 assert.equal(appleMigrations.length,1);assert.equal(new URL(appleMigrations[0][0]).username,env.DATABASE_MIGRATION_ROLE);assert.equal(appleMigrations[0][4],join(f.source,"src/cli/migrate.ts"));
 assert.deepEqual(readdirSync(f.temp),[env.AUTH_APPLE_DB_ENV_FILE.slice(f.temp.length+1)]);assert.match(env.AUTH_APPLE_DB_ENV_FILE,/\/auth-apple-db\.[A-Za-z0-9]{6}$/);
 assert.equal(statSync(env.AUTH_APPLE_DB_ENV_FILE).mode&0o777,0o600);
 const child=Object.fromEntries(readFileSync(env.AUTH_APPLE_DB_ENV_FILE,"utf8").trim().split("\n").map(line=>{const i=line.indexOf("=");return [line.slice(0,i),line.slice(i+1)];}));
 assert.deepEqual(Object.keys(child).sort(),["DATABASE_RUNTIME_ROLE","DATABASE_RUNTIME_URL","EMAIL_LOG_PATH","EMAIL_TRANSPORT","JWT_PRIVATE_KEY_PATH","JWT_PUBLIC_KEY_PATH","NODE_ENV"]);
 const appleRuntime=new URL(child.DATABASE_RUNTIME_URL);
 assert.equal(appleRuntime.host,appleAdmin.host);assert.equal(appleRuntime.pathname,appleAdmin.pathname);assert.equal(appleRuntime.username,env.DATABASE_RUNTIME_ROLE);assert.equal(child.DATABASE_RUNTIME_ROLE,env.DATABASE_RUNTIME_ROLE);
 assert.equal(child.JWT_PRIVATE_KEY_PATH,f.jwtPrivate);assert.equal(child.JWT_PUBLIC_KEY_PATH,f.jwtPublic);assert.equal(child.EMAIL_TRANSPORT,"log");assert.equal(child.EMAIL_LOG_PATH,"/dev/null");assert.equal(child.NODE_ENV,"test");
});

test("workflow service port and provisioning default stay on the CI service endpoint",()=>{
 const workflow=readFileSync(resolve(".github/workflows/auth-pr-check.yml"),"utf8");
 assert.ok(workflow.includes("- 5432:5432"));
 assert.ok(readFileSync(script,"utf8").includes("port=${PGPORT:-5432}"));
});
