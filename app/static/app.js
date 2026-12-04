// Copia o endereço MCP.
document.querySelectorAll("[data-copiar]").forEach((b) => b.addEventListener("click", async () => {
  const campo = document.getElementById(b.dataset.copiar);
  campo.select();
  await navigator.clipboard.writeText(campo.value);
  b.textContent = "Copiado";
}));

// O token da nova senha vem no fragmento do endereço.
const token = document.getElementById("token");
if (token && location.hash.length > 1) {
  token.value = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
}

// Atualiza a prévia sem recarregar a página.
const previa = document.getElementById("previa");
if (previa) {
  const base = `/arquivos/${previa.dataset.id}`;
  let rev = Number(previa.dataset.rev);
  const carregar = (n, r) => new Promise((ok, falha) => {
    const img = new Image(992, 1403);
    img.alt = `Página ${n}`;
    img.onload = () => ok(img);
    img.onerror = falha;
    img.src = `${base}/paginas/${n}.png?r=${r}`;
  });
  const conferir = async () => {
    let espera = 1000;
    try {
      if (!document.hidden) {
        const r = await fetch(`${base}/estado`, { redirect: "manual" });
        if (r.status === 404 || r.type === "opaqueredirect" || r.status === 401) {
          document.getElementById("estado").textContent = "O arquivo não está mais disponível. Recarregue a página.";
          return;
        }
        if (!r.ok) throw new Error();
        const novo = await r.json();
        if (novo.revision !== rev) {
          const imgs = await Promise.all(Array.from({ length: novo.pages }, (_, i) => carregar(i + 1, novo.revision)));
          previa.replaceChildren(...imgs);
          rev = novo.revision;
        }
      }
    } catch { espera = 4000; }
    setTimeout(conferir, espera);
  };
  setTimeout(conferir, 1000);
}
