// Esempio per la prova: deve dare la stessa uscita prima e dopo l'offuscamento.
const CHIAVE_SEGRETA = 'sconto-natale-2026';
function prezzoFinale(prezzo, codice) {
  const sconto = codice === CHIAVE_SEGRETA ? 0.2 : 0;
  return Math.round(prezzo * (1 - sconto) * 100) / 100;
}
const carrello = [19.9, 5.5, 42];
const totale = carrello.reduce((s, p) => s + p, 0);
console.log('totale', totale.toFixed(2));
console.log('con codice', prezzoFinale(totale, 'sconto-natale-2026').toFixed(2));
console.log('senza codice', prezzoFinale(totale, 'altro').toFixed(2));
