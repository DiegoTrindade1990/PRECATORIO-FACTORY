// monta-bundle-v10.js — monta o bundle de deploy da V10 (oficial e teste)
// a partir das duas fontes: o portão de login (webhook/pf-auth-wrapper.js)
// e o worker interno (demo/precatorio-factory-v10-v2.js).
//
// Fórmula verificada byte a byte contra o bundle em produção (v2.5):
//   bundle = wrapper + "\n" + inner,
//   com o export do inner trocado de
//     export { src_default as default };
//   para
//     export { PF_AUTH_WORKER as default };
//   (com uma linha em branco antes do export final).
//
// Regras de segurança do script (falha se qualquer uma quebrar):
// - exatamente 1 ocorrência de "export { PF_AUTH_WORKER as default };"
// - 0 ocorrências de "export { src_default as default };"

const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const wrapperPath = path.join(root, "webhook", "pf-auth-wrapper.js");
const innerPath = path.join(root, "demo", "precatorio-factory-v10-v2.js");
const bundlePath = path.join(root, "demo", "precatorio-factory-v10-auth-v2.js");

function fail(msg) {
  console.error("ERRO: " + msg);
  process.exit(1);
}

const wrapper = fs.readFileSync(wrapperPath, "utf8");
const inner = fs.readFileSync(innerPath, "utf8");

if (!inner.includes("export { src_default as default };")) {
  fail("o worker interno não tem o export esperado 'export { src_default as default };'");
}
if (wrapper.includes("export { PF_AUTH_WORKER as default };")) {
  fail("o wrapper já contém um export de PF_AUTH_WORKER — a montagem seria duplicada");
}

const innerFixed = inner.replace(
  "export { src_default as default };",
  "\nexport { PF_AUTH_WORKER as default };"
);
const bundle = wrapper + "\n" + innerFixed;

const count = (s, sub) => s.split(sub).length - 1;
if (count(bundle, "export { PF_AUTH_WORKER as default };") !== 1) {
  fail("o bundle precisa ter exatamente 1 export de PF_AUTH_WORKER");
}
if (count(bundle, "export { src_default as default };") !== 0) {
  fail("o bundle ainda contém o export de src_default");
}
if (!bundle.endsWith("export { PF_AUTH_WORKER as default };\n")) {
  fail("o bundle precisa terminar com o export de PF_AUTH_WORKER");
}

const before = fs.existsSync(bundlePath) ? fs.readFileSync(bundlePath, "utf8") : null;
fs.writeFileSync(bundlePath, bundle);
console.log(
  before === bundle
    ? "Bundle já estava atualizado: demo/precatorio-factory-v10-auth-v2.js"
    : "Bundle montado: demo/precatorio-factory-v10-auth-v2.js (" + bundle.length + " bytes)"
);
