// Look up an element that ui/template.html guarantees; fail loudly if it is missing.
export function el<T extends HTMLElement = HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw Error("Missing element #" + id);
  return found as T;
}
