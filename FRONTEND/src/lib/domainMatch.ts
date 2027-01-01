// "evil-paypal.com" ends with "paypal.com" but is not paypal.com or one of
// its subdomains; a plain endsWith made look-alike hosts read as matching.
export function isSameOrSubdomain(host: string, domain: string): boolean {
  const h = host.toLowerCase();
  const d = domain.toLowerCase();
  return h === d || h.endsWith('.' + d);
}
