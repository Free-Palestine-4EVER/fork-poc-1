// Enumerates borrow positions from PositionAdjusted logs and computes what an attacker can take
// at various points of the oracle staleness window. Runs in CI (node scripts/scan.mjs).
const RPC = process.env.RPC_URL || 'https://ethereum-rpc.publicnode.com';
const FORK_BLOCK = 26731663;
let BLOCK = 'latest';
let BLOCK_NUM = 0;

const WAD = 10n ** 18n;
const MIN_LIQ = 10000n * WAD;

// ---------- keccak256 (same implementation used for the selector checks) ----------
const M = (1n << 64n) - 1n;
const rl = (x, n) => n ? (((x << BigInt(n)) | (x >> BigInt(64 - n))) & M) : x;
const RC = [0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
const ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
function KF(A) {
  for (let r = 0; r < 24; r++) {
    const C = [A[0]^A[5]^A[10]^A[15]^A[20], A[1]^A[6]^A[11]^A[16]^A[21], A[2]^A[7]^A[12]^A[17]^A[22], A[3]^A[8]^A[13]^A[18]^A[23], A[4]^A[9]^A[14]^A[19]^A[24]];
    const D = [C[4]^rl(C[1],1), C[0]^rl(C[2],1), C[1]^rl(C[3],1), C[2]^rl(C[4],1), C[3]^rl(C[0],1)];
    for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) A[x + 5*y] ^= D[x];
    const B = new Array(25).fill(0n);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) B[y + 5*((2*x + 3*y) % 5)] = rl(A[x + 5*y], ROT[x][y]);
    for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) { const i = x + 5*y; A[i] = B[i] ^ (((~B[((x+1)%5) + 5*y]) & M) & B[((x+2)%5) + 5*y]); }
    A[0] ^= RC[r];
  }
}
function keccakHex(str) {
  const b = new TextEncoder().encode(str), p = 136 - (b.length % 136), d = new Uint8Array(b.length + p);
  d.set(b); d[b.length] ^= 1; d[d.length - 1] ^= 128;
  const A = new Array(25).fill(0n);
  for (let o = 0; o < d.length; o += 136) {
    for (let i = 0; i < 17; i++) { let l = 0n; for (let j = 7; j >= 0; j--) l = (l << 8n) | BigInt(d[o + i*8 + j]); A[i] ^= l; }
    KF(A);
  }
  let out = '';
  for (let i = 0; i < 4; i++) { let l = A[i]; for (let j = 0; j < 8; j++) { out += Number(l & 255n).toString(16).padStart(2, '0'); l >>= 8n; } }
  return out;
}
const sel = (s) => '0x' + keccakHex(s).slice(0, 8);
const TOPIC = '0x' + keccakHex('PositionAdjusted(address,int256,int256)');
const SEL = {
  coll: sel('collateralBalances(address)'),
  debt: sel('getDebtOf(address)'),
  red: sel('isRedeemable(address)'),
  price: sel('getCollateralPrice()'),
  cf: sel('collateralFactor()'),
  fee: sel('redeemFeeBps()'),
  th: sel('stalenessThreshold()'),
  tfd: sel('totalFreeDebt()'),
  tpd: sel('totalPaidDebt()'),
};

async function rpc(method, params) {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
      const j = await r.json();
      if (j.error) throw new Error(JSON.stringify(j.error));
      return j.result;
    } catch (e) {
      if (attempt === 3) throw e;
      await new Promise((res) => setTimeout(res, 400 * (attempt + 1)));
    }
  }
}
const callAt = (to, data) => rpc('eth_call', [{ to, data }, BLOCK]);
const pad = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const U = (hex) => BigInt(hex === '0x' ? '0x0' : hex);
const W = (x) => x.toString().padStart(64, '0').slice(-64);

async function scanLogs(lender, fromBlock) {
  const addrs = new Set();
  let chunk = 1500;
  let s = fromBlock;
  let fails = 0, calls = 0;
  while (s <= BLOCK_NUM) {
    const e = Math.min(s + chunk - 1, BLOCK_NUM);
    try {
      const logs = await rpc('eth_getLogs', [{ address: lender, fromBlock: '0x' + s.toString(16), toBlock: '0x' + e.toString(16), topics: [TOPIC] }]);
      calls++;
      for (const l of logs) if (l.topics && l.topics[1]) addrs.add('0x' + l.topics[1].slice(26).toLowerCase());
      s = e + 1;
    } catch (err) {
      fails++;
      if (chunk > 120) { chunk = Math.floor(chunk / 2); } else { s = e + 1; }
    }
  }
  return { addrs: [...addrs], fails, calls, chunk };
}

function simulateLiquidation(coll, debt, price, cf, fNum, fDen) {
  const P = price * fNum / fDen;
  let c = coll * P / WAD;
  let D = debt;
  let collLeft = coll;
  let seizedValue = 0n;
  let repayTotal = 0n;
  for (let i = 0; i < 80; i++) {
    if (D === 0n || c === 0n) break;
    if (c * cf / 10000n >= D) break;
    let liq = D / 4n;
    if (liq < MIN_LIQ) liq = D < MIN_LIQ ? D : MIN_LIQ;
    const ltvBps = D * 10000n / c;
    let inc;
    if (ltvBps <= cf) inc = 0n;
    else if (ltvBps >= cf + 500n) inc = 1000n;
    else inc = (ltvBps - cf) * 1000n / 500n;
    const maxRepay = c * 10000n / (10000n + inc);
    const repay = liq < maxRepay ? liq : maxRepay;
    if (repay === 0n) break;
    if (repay === maxRepay) {
      seizedValue += c;
      c = 0n; collLeft = 0n;
    } else {
      const val = repay * (10000n + inc) / 10000n;
      const tok = val * WAD / P;
      seizedValue += val;
      c -= val;
      collLeft = collLeft > tok ? collLeft - tok : 0n;
    }
    repayTotal += repay;
    D -= repay;
  }
  const trueValue = seizedValue * fDen / fNum;
  return { seizedTokens: coll - collLeft, repayTotal, trueValue, profit: trueValue > repayTotal ? trueValue - repayTotal : 0n };
}

function redeemCalc(coll, debt, price, fee, fNum, fDen) {
  const P = price * fNum / fDen;
  if (P === 0n) return { profit: 0n, amountIn: 0n };
  const maxIn = coll * P * 10000n / WAD / (10000n - fee);
  const amountIn = debt < maxIn ? debt : maxIn;
  let out = amountIn * WAD * (10000n - fee) / P / 10000n;
  if (out > coll) out = coll;
  const trueValue = out * price / WAD;
  return { profit: trueValue > amountIn ? trueValue - amountIn : 0n, amountIn };
}

const fmt = (x) => (Number(x) / 1e18).toLocaleString('en-US', { maximumFractionDigits: 2 });

async function main() {
  BLOCK_NUM = Number(BigInt(await rpc('eth_blockNumber', [])));
  console.log('scan block=' + BLOCK_NUM + ' (fork block ' + FORK_BLOCK + ') rpc=' + RPC);
  console.log('keccak_ok=' + (keccakHex('') === 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470') + ' totalSupplySel=' + sel('totalSupply()'));
  console.log('sels ' + JSON.stringify(SEL));
  const LENDERS = {
    SwanUSD: { a: '0x4ed5c72816aBc1b67ac31DdAbE31cff4a8c56a15', from: 26600000 },
    invUSD: { a: '0xf8b349da9244253288f6853835e6582955fd49c9', from: 26540000 },
  };
  for (const [name, l] of Object.entries(LENDERS)) {
    console.log('==== ' + name + ' ' + l.a + ' @ block ' + BLOCK_NUM + ' ====');
    let cfHex;
    try {
      cfHex = await callAt(l.a, SEL.cf);
    } catch (e) {
      console.log('cf call failed sel=' + SEL.cf + ' err=' + e.message);
      throw e;
    }
    let priceHex;
    try {
      priceHex = await callAt(l.a, SEL.price);
    } catch (e) {
      console.log('price call failed sel=' + SEL.price + ' err=' + e.message);
      throw e;
    }
    const price = U('0x' + priceHex.slice(2, 66));
    const cf = U(cfHex);
    const feeHex = await callAt(l.a, SEL.fee);
    const fee = U(feeHex);
    const thHex = await callAt(l.a, SEL.th);
    const th = U(thHex);
    console.log(`price=${fmt(price)} cf=${cf} feeBps=${fee} stalenessThresholdH=${Number(th) / 3600}`);

    const scan = await scanLogs(l.a, l.from);
    console.log(`addresses=${scan.addrs.length} logCalls=${scan.calls} fails=${scan.fails} chunk=${scan.chunk}`);

    const rows = [];
    for (const addr of scan.addrs) {
      const [cHex, dHex, rHex] = await Promise.all([
        callAt(l.a, SEL.coll + pad(addr)),
        callAt(l.a, SEL.debt + pad(addr)),
        callAt(l.a, SEL.red + pad(addr)),
      ]);
      const coll = U(cHex), debt = U(dHex), red = U(rHex) !== 0n;
      if (coll === 0n && debt === 0n) continue;
      rows.push({ addr, coll, debt, red, value: coll * price / WAD });
    }
    const withDebt = rows.filter((r) => r.debt > 0n);
    const totalValue = rows.reduce((a, r) => a + r.value, 0n);
    const totalDebt = withDebt.reduce((a, r) => a + r.debt, 0n);
    console.log(`positions=${rows.length} withDebt=${withDebt.length} collateralValue=${fmt(totalValue)} debt=${fmt(totalDebt)}`);

    // LTV histogram of positions with debt
    const buckets = [0, 0, 0, 0, 0, 0];
    for (const r of withDebt) {
      if (r.value === 0n) { buckets[5]++; continue; }
      const ltv = Number(r.debt * 10000n / r.value) / 100; // percent
      if (ltv < 50) buckets[0]++; else if (ltv < 65) buckets[1]++; else if (ltv < 75) buckets[2]++; else if (ltv < 81.5) buckets[3]++; else if (ltv < 85) buckets[4]++; else buckets[5]++;
    }
    console.log(`ltv% buckets [<50, 50-65, 65-75, 75-81.5, 81.5-85, >85]=${buckets.join(',')}`);

    for (const [label, fNum, fDen] of [['now f=1', 1n, 1n], ['stale+1h f=23/24', 23n, 24n], ['stale+6h f=3/4', 3n, 4n], ['stale+12h f=1/2', 1n, 2n], ['stale+23h f=1/24', 1n, 24n]]) {
      let liqProfit = 0n, liqSeized = 0n, liqRepay = 0n, liqCount = 0;
      for (const r of withDebt) {
        const s = simulateLiquidation(r.coll, r.debt, price, cf, fNum, fDen);
        if (s.profit > 0n) { liqCount++; liqProfit += s.profit; liqSeized += s.seizedTokens * price / WAD; liqRepay += s.repayTotal; }
      }
      let redeemProfit = 0n, redeemIn = 0n;
      for (const r of rows) {
        if (!r.red || r.debt === 0n) continue;
        const x = redeemCalc(r.coll, r.debt, price, fee, fNum, fDen);
        redeemProfit += x.profit; redeemIn += x.amountIn;
      }
      console.log(`${label}: liquidatablePositions=${liqCount} liqProfit=${fmt(liqProfit)} liqCollateralSeized=${fmt(liqSeized)} liqCoinSpent=${fmt(liqRepay)} | redeemProfit=${fmt(redeemProfit)} redeemCoin=${fmt(redeemIn)} | TOTAL attacker profit=${fmt(liqProfit + redeemProfit)}`);
    }
    console.log(`sentinel writeOff maxTake (all collateral) = ${fmt(totalValue)}`);

    // detail of largest positions
    withDebt.sort((a, b) => (b.debt > a.debt ? 1 : -1));
    console.log('top positions:');
    for (const r of withDebt.slice(0, 15)) {
      const ltv = r.value === 0n ? 'inf' : (Number(r.debt * 10000n / r.value) / 100).toFixed(2);
      console.log(`  ${r.addr} coll=${fmt(r.coll)} value=${fmt(r.value)} debt=${fmt(r.debt)} ltv%=${ltv} redeemable=${r.red}`);
    }
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
