const OSV='https://api.osv.dev/v1/querybatch';
export async function auditDependencies(packages,{fetchImpl=globalThis.fetch}={}){
  if(!Array.isArray(packages)||packages.length===0) throw new Error('Provide packages array with name and version');
  const queries=packages.map(p=>({package:{name:String(p.name),ecosystem:p.ecosystem||'npm'},version:String(p.version||'')}));
  const r=await fetchImpl(OSV,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({queries})});
  if(!r.ok) throw new Error(`OSV ${r.status}`); const data=await r.json();
  return {packages:packages.map((p,i)=>({name:p.name,version:p.version||null,ecosystem:p.ecosystem||'npm',vulnerabilities:(data.results?.[i]?.vulns||[]).map(v=>({id:v.id,summary:v.summary,severity:v.severity||[],affected:v.affected||[],references:v.references||[]}))})),source:OSV,checkedAt:new Date().toISOString()};
}
