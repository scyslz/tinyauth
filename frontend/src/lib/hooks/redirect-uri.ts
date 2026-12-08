type IuseRedirectUri = {
  url?: URL;
  valid: boolean;
  trusted: boolean;
  allowedProto: boolean;
  httpsDowngrade: boolean;
};

export const useRedirectUri = (
  redirect_uri: string | undefined,
  cookieDomain: string,
  appUrl: string,
  subdomainsEnabled: boolean,
  allowedRedirects: string[] = [],
): IuseRedirectUri => {
  let isValid = false;
  let isTrusted = false;
  let isAllowedProto = false;
  let isHttpsDowngrade = false;

  let appUrlObj: URL;

  try {
    appUrlObj = new URL(appUrl);
  } catch {
    return {
      valid: isValid,
      trusted: isTrusted,
      allowedProto: isAllowedProto,
      httpsDowngrade: isHttpsDowngrade,
    };
  }

  if (!redirect_uri) {
    return {
      valid: isValid,
      trusted: isTrusted,
      allowedProto: isAllowedProto,
      httpsDowngrade: isHttpsDowngrade,
    };
  }

  let url: URL;

  try {
    url = new URL(redirect_uri);
  } catch {
    return {
      valid: isValid,
      trusted: isTrusted,
      allowedProto: isAllowedProto,
      httpsDowngrade: isHttpsDowngrade,
    };
  }

  isValid = true;

  if (isTrustedDomain(url, appUrlObj, cookieDomain, subdomainsEnabled, allowedRedirects)) {
    isTrusted = true;
  }

  if (url.protocol == "http:" || url.protocol == "https:") {
    isAllowedProto = true;
  }

  if (window.location.protocol == "https:" && url.protocol == "http:") {
    isHttpsDowngrade = true;
  }

  return {
    url,
    valid: isValid,
    trusted: isTrusted,
    allowedProto: isAllowedProto,
    httpsDowngrade: isHttpsDowngrade,
  };
};

// https://www.geeksforgeeks.org/javascript/how-to-check-if-a-string-is-a-valid-ip-address-format-in-javascript
const isIP = (str: string): boolean => {
  const ipv4 =
      /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 =
      /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
  return ipv4.test(str) || ipv6.test(str) || str.startsWith("[");
}

const trimPeriod = (str: string): string => {
  if(str.lastIndexOf('.') === (str.length - 1)){
    str = str.substring(0, str.length - 1);
  }
  return str
}

const effectivePort = (url: URL): string => {
  if (url.port) {
    return url.port;
  }
  return url.protocol === "https:" ? "443" : "80";
}

// Returns the registrable domain (eTLD+1) by stripping subdomains down to the
// last two labels. Deliberately simple: the full PSL lives on the backend, and
// this is only used to decide whether to attempt the SSO relay.
const registrableDomain = (url: URL): string => {
  const parts = url.hostname.toLowerCase().replace(/\.$/, "").split(".");
  if (parts.length <= 2) {
    return parts.join(".");
  }
  return parts.slice(-2).join(".");
};

export const isCrossDomain = (target: URL, appUrl: URL): boolean =>
  registrableDomain(target) !== registrableDomain(appUrl);

// Matches the backend check in utils.IsAllowedRedirect. An entry covers its
// own hostname and all subdomains with a dot boundary, so https://app.b.com
// allows app.b.com and *.app.b.com but not evilapp.b.com.
const isAllowedRedirect = (url: URL, allowedRedirects: string[]): boolean => {
  const hostname = trimPeriod(url.hostname).toLowerCase();

  for (const candidate of allowedRedirects) {
    let allowed: URL;

    try {
      allowed = new URL(candidate);
    } catch {
      continue;
    }

    if (allowed.protocol !== url.protocol) {
      continue;
    }

    if (allowed.username || allowed.password || url.username || url.password) {
      continue;
    }

    const allowedHost = trimPeriod(allowed.hostname).toLowerCase();

    if (hostname !== allowedHost && !hostname.endsWith("." + allowedHost)) {
      continue;
    }

    if (effectivePort(allowed) === effectivePort(url)) {
      return true;
    }
  }

  return false;
};

export const isTrustedDomain = (
  url: URL,
  appUrl: URL,
  cookieDomain: string,
  subdomainsEnabled: boolean,
  allowedRedirects: string[] = [],
): boolean => {
  if (isAllowedRedirect(url, allowedRedirects)) {
    return true;
  }

  if (isIP(url.hostname)) {
    return false;
  }

  if (url.port != appUrl.port) {
    return false;
  }

  if (trimPeriod(url.hostname) == trimPeriod(appUrl.hostname)) {
    return true;
  }

  if (!subdomainsEnabled) {
    return false;
  }

  return trimPeriod(url.hostname).endsWith("." + cookieDomain.toLowerCase())
      || trimPeriod(url.hostname) == cookieDomain.toLowerCase();
};
