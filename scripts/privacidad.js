"use strict";
const MARCA = "[OCULTO]";
const NOMBRES_EXACTOS = new Set([
  "code",
  "sid",
  "key",
  "pin",
  "sig",
  "nonce",
  "state",
  "ticket",
  "user",
  "usuario",
  "username",
  "login",
  "mail",
  "tel",
  "movil",
  "account",
  "cuenta",
  "iban",
  "dni",
  "documento",
  "ssn",
  "pass",
  "pwd",
  "saml",
  "samlresponse",
  "samlrequest",
  "hash",
  "mfa",
  "vcode",
  "magic",
  "u",
  "e",
  "p",
  "id",
  "uid",
  "userid",
  "cid",
  "rut",
  "nit",
  "curp",
  "nss",
  "sess",
  "pw",
  "psw",
  "pss",
  "cred",
  "otc",
  "tan",
  "cod"
]);
const FRAGMENTOS = [
  "token",
  "passw",
  "contrasen",
  "clave",
  "secret",
  "session",
  "sesion",
  "apikey",
  "otp",
  "jwt",
  "cedula",
  "credential",
  "credencial",
  "signature",
  "firma",
  "cvv",
  "cvc",
  "tarjeta",
  "card",
  "email",
  "correo",
  "phone",
  "telefono",
  "celular",
  "whatsapp",
  "auth",
  "bearer",
  "cookie",
  "verif",
  "recovery",
  "reset",
  "invite",
  "invitacion",
  "oauth",
  "amz",
  "goog",
  "sessid",
  "codigo",
  "code"
];
const RE_EMAIL = /[A-Za-z0-9._%+-]+(@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const RE_CEDULA = /(^|[^0-9])\d{3}[- .]?\d{7}[- .]?\d([^0-9]|$)/;
const RE_TEL_DO = /(^|[^0-9])(\+?1[- .]?)?\(?(809|829|849)\)?[- .]?\d{3}[- .]?\d{4}([^0-9]|$)/;
const RE_DIGITOS_LARGOS = /\d{10,}/;
const RE_HEX = /^[a-f0-9]{16,}$/i;
const RE_B64 = /^[A-Za-z0-9+/_-]{8,}={0,2}$/;
function nombreSensible(nombre) {
  const n = String(nombre).toLowerCase().replace(/[^a-z0-9]/g, "");
  if (!n) return false;
  return NOMBRES_EXACTOS.has(n) || FRAGMENTOS.some((f) => n.includes(f));
}
function luhn(digitos) {
  let suma = 0, doble = false;
  for (let i = digitos.length - 1; i >= 0; i--) {
    let d = digitos.charCodeAt(i) - 48;
    if (doble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    suma += d;
    doble = !doble;
  }
  return suma % 10 === 0;
}
function tieneTarjeta(v) {
  const m = v.match(/\d[\d -]{11,22}\d/g) || [];
  return m.some((x) => {
    const d = x.replace(/\D/g, "");
    return d.length >= 13 && d.length <= 19 && luhn(d);
  });
}
function pareceToken(v) {
  if (!v || v.length < 16) return false;
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v)) return true;
  if (RE_HEX.test(v)) return true;
  return v.length >= 20 && /^[A-Za-z0-9_\-%.~+/=]+$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v);
}
function base64ConCorreo(v) {
  if (!RE_B64.test(v) || v.length > 512) return false;
  try {
    const t = Buffer.from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    return RE_EMAIL.test(t);
  } catch (e) {
    return false;
  }
}
function tipoSensible(valor) {
  let v = String(valor == null ? "" : valor);
  try {
    v = decodeURIComponent(v);
  } catch (e) {
  }
  if (!v) return null;
  if (RE_EMAIL.test(v) || base64ConCorreo(v)) return "correo";
  if (tieneTarjeta(v)) return "tarjeta";
  if (RE_CEDULA.test(v)) return "cedula";
  if (RE_TEL_DO.test(v)) return "telefono";
  if (pareceToken(v)) return "token";
  if (RE_DIGITOS_LARGOS.test(v)) return "numero";
  return null;
}
const MAX_PARAMETROS = 40;
const PASO_CUENTA = /^(reset|restablec\w*|recover\w*|recuper\w*|verif\w*|confirm\w*|activ\w*|validat\w*|validar|invit\w*|unsubscribe|magic\w*|token|otp|auth|oauth|sso|session|sesion|passw\w*|contrasena|clave|codigo|code|unlock|desbloque\w*)$/;
const esPasoCuenta = s => String(s).toLowerCase().split(/[-_.]/).some(p => PASO_CUENTA.test(p));
function pareceCodigo(v){
  if(/^\d{4,}$/.test(v)) return true;
  if(!/^[A-Za-z0-9_-]{5,}$/.test(v)) return false;
  const saltos = (v.match(/[a-z][A-Z]/g) || []).length;
  if(saltos < 2 && /^([a-z]+\d{0,2}|\d{1,4})([-_]([a-z]+\d{0,2}|\d{1,4}))*$/i.test(v)) return false;
  return saltos >= 3 || (/\d/.test(v) && /[A-Za-z]/.test(v));
}
const NOMBRES_COMUNES = /^(utm\w*|lang|hl|locale|ref|page|pagina|step|paso|ver|version|cat|categoria|source|campaign|format|size|theme)$/;
function valorOpaco(nombre, valor){
  if(NOMBRES_COMUNES.test(String(nombre).toLowerCase())) return false;
  return /^\d{5,}$/.test(valor) || (valor.length >= 6 && /\d/.test(valor) && /[A-Za-z]/.test(valor) && !/^[\w-]+(\.[\w-]+)+(\/|$)/.test(valor) && !/^\//.test(valor));
}
function sanearUrl(entrada, profundidad = 0) {
  if (typeof entrada !== "string" || entrada.length > 4096) return null;
  let u;
  try {
    u = new URL(entrada.trim());
  } catch (e) {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  const tipos = new Set();
  if (u.username || u.password) {
    u.username = "";
    u.password = "";
    tipos.add("credenciales");
  }
  if (u.hash) {
    if (/[=@]/.test(u.hash) || tipoSensible(u.hash.slice(1))) tipos.add("fragmento");
    u.hash = "";
  }
  u.pathname = u.pathname.split("/").map((seg, k, segs) => seg.split(";").map((parte, i) => {
    const eq = parte.indexOf("=");
    if (i > 0 && eq > 0) {
      const nombre = parte.slice(0, eq);
      if (nombreSensible(nombre) || tipoSensible(parte.slice(eq + 1))) {
        tipos.add("parametro");
        return `${nombre}=${MARCA}`;
      }
      return parte;
    }
    const t = tipoSensible(parte) || (k > 0 && esPasoCuenta(segs[k - 1]) && pareceCodigo(parte) ? "codigo" : null);
    if (t) {
      tipos.add(t);
      return MARCA;
    }
    return parte;
  }).join(";")).join("/");
  const pares = [...u.searchParams];
  if (pares.length > MAX_PARAMETROS) {
    u.search = "";
    tipos.add("parametro");
  } else if (pares.length) {
    const limpios = pares.map(([nombre, valor]) => {
      if (nombreSensible(nombre)) {
        tipos.add("parametro");
        return [nombre, MARCA];
      }
      if (/^https?:\/\//i.test(valor) && profundidad < 2) {
        const dentro = sanearUrl(valor, profundidad + 1);
        if (dentro) {
          dentro.tipos.forEach((x) => tipos.add(x));
          return [nombre, dentro.url];
        }
        tipos.add("parametro");
        return [nombre, MARCA];
      }
      const t = tipoSensible(valor) || (valorOpaco(nombre, valor) ? "parametro" : null);
      if (t) {
        tipos.add(t);
        return [nombre, MARCA];
      }
      return [nombre, valor];
    });
    u.search = "";
    limpios.forEach(([n, v]) => u.searchParams.append(n, v));
  }
  return { url: u.toString(), tipos: [...tipos] };
}
function enmascararTexto(texto) {
  return String(texto == null ? "" : texto).replace(new RegExp(RE_EMAIL.source, "g"), MARCA).replace(/\d[\d -]{11,22}\d/g, (m) => tieneTarjeta(m) ? MARCA : m).replace(/\b\d{3}[- .]?\d{7}[- .]?\d\b/g, MARCA).replace(/(\+?1[- .]?)?\(?\b(809|829|849)\)?[- .]?\d{3}[- .]?\d{4}\b/g, MARCA).replace(/[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, MARCA);
}
function urlParaVisitar(entrada) {
  const s = sanearUrl(entrada);
  if (!s) return null;
  const u = new URL(s.url);
  u.search = "";
  return u.toString();
}
module.exports = { sanearUrl, enmascararTexto, urlParaVisitar, tipoSensible, nombreSensible, MARCA };
