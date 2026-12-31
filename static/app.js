(()=>{const $=id=>document.getElementById(id), page=$('page'),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

let history=[],mode='single',draft={},selected=[],report,controller,detail=0,tab='References',cfg=JSON.parse(localStorage.getItem('composight-options')||'{}');

const btn=(label,act,blue=false)=>`<button class="button ${blue?'blue':''}" data-act="${act}">${label}</button>`, title=(s,p='')=>`<div class="intro"><div><h1>${s}</h1><p>${p}</p></div></div>`, block=s=>`<div class="panel">${s}</div>`, table=(cols,rows)=>`<div class="scroll"><table><thead><tr>${cols.map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`,badge=s=>`<span class="pill ${s==='No flags'||s==='Digest match'||s==='Match'||s==='Verified'||s==='Provenance verified'?'ok':['Needs review','Conflicting references','Conflict','Failed','Different','Different repository','Branch differs','Verification failed','Digest mismatch','Conditions not met'].includes(s)?'bad':''}">${esc(s)}</span>`,go=r=>{if(location.hash==='#'+r)route();else location.hash=r},iso=t=>new Date(t).toLocaleString(),api=async(url,opts)=>{const res=await fetch(url,opts);if(!res.ok)throw Error((await res.json()).detail||'Request failed');return res},post=(body)=>({method:'POST',headers:{'Content-Type':'application/json','x-composight':'1'},body:JSON.stringify(body)}),msg=s=>{const t=$('toast');t.textContent=s;t.hidden=false;setTimeout(()=>t.hidden=true,4000)};

function histories(rows){return rows.length?table(['Date','Scan','Review status','Open'],rows.map(r=>[iso(r.started),esc(r.title),badge(r.outcome),btn('View','view:'+r.id)])):'<div class="empty"><h3>No scans yet</h3><p>Your completed scans will appear here.</p></div>'}


function coverage(c){
  const metrics=[['source_compared','Commit references'],['download_compared','Download records'],['digest_compared','SHA-256 compared'],['provenance_verified','Provenance verified']];
  return `<div class="metrics">${metrics.map(([key,name])=>`<div><span>${name}</span><b>${c[key]} <small>/ ${c.packages}</small></b><progress aria-label="${name}" max="${c.packages||1}" value="${c[key]}"></progress></div>`).join('')}</div>
    <p class="footnote">Counts include packages with at least one check in each category. Comparisons include differences.<br>Files by digest within each package — ${c.files_checked} checked · ${c.files_review} to review.</p>`;
}
function home(){
  const latest=history[0];
  const glyph=d=>`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="${d}"/></svg>`;
  page.innerHTML=`<section class="hero"><div class="kicker">COMPOSER SECURITY</div>
    <h1>Dependency overview</h1><p>Compare package records and verify the files you receive.</p>
    <div class="hero-links">${btn('New scan','new',true)}<a href="#history" class="link">View history →</a></div>
    <svg class="network" aria-hidden="true" viewBox="0 0 420 220">
    <g fill="none" stroke="#88bdf6" stroke-width="1.4"><circle cx="240" cy="110" r="94" stroke-dasharray="4 6"/><circle cx="240" cy="110" r="75"/><path d="M15 110h150m150 0h100M57 56h70l54 54m123 0 50-50h47M35 163h102l42-42m128 0 43 43h45"/></g>
    <g fill="#fff" stroke="#337bfa" stroke-width="3">${[[57,56],[94,110],[72,163],[354,60],[383,110],[350,164],[240,35],[240,185]].map(([x,y])=>`<circle cx="${x}" cy="${y}" r="4"/>`).join('')}</g>
    <path d="M240 51l51 21v34q0 38-51 64-51-26-51-64V72Z" fill="#fff" stroke="#3270ee" stroke-width="3"/>
    <path d="M240 61l41 18v27q0 30-41 53-41-23-41-53V79Z" fill="#e5f5ff"/>
    <path d="M218 107l15 15 30-33" fill="none" stroke="#008f9b" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/></svg></section>`+
    (latest?block(`<div class="line"><div><h2>Latest scan</h2><p>${esc(latest.title)} · ${iso(latest.started)}</p></div>${btn(latest.coverage.review+' to review →','view:'+latest.id)}</div>`+coverage(latest.coverage)):'')+
    `<div class="choices actions">${[
      ['single','One release','Compare a package version on Packagist and GitHub.','M12 2 3 7v10l9 5 9-5V7ZM3 7l9 5 9-5M12 12v10M8 5l9 5'],
      ['project','Project lockfile','Review selected dependencies in composer.lock.','M5 2h9l5 5v15H5ZM14 2v6h5M9 12h6m-6 4h4']
    ].map(([a,b,c,d])=>`<button class="choice panel" data-act="${a}"><span class="fileicon">${glyph(d)}</span><span><b>${b} →</b><p>${c}</p></span></button>`).join('')}</div>`+
    block(`<div class="line"><h2>Recent scans</h2><a class="link" href="#history">All scans →</a></div>${histories(history.slice(0,4))}`);
}
function verificationOptions(){
  const val=id=>($(id)?.value||'').trim();
  return {identity:val('identity'),issuer:val('issuer'),build_repo:val('buildrepo'),build_commit:val('buildcommit')};
}
function advanced(){
  return `<details class="advanced"><summary>Advanced verification settings</summary>
    <p>Leave blank to use the recorded source and GitHub Actions. Overrides apply to the next check on this page, including a selected ZIP member. Changing the repository also changes where the commit is resolved.</p>
    <div class="fields"><label>Expected build repository<input id="buildrepo" placeholder="owner/repository"></label>
    <label>Expected build commit<input id="buildcommit" placeholder="Full 40-character commit"></label>
    <label>Expected signer identity<input id="identity" placeholder="Exact workflow identity"></label>
    <label>Expected issuer<input id="issuer" placeholder="https://token.actions.githubusercontent.com"></label></div>
    <small>Enter signer and issuer together. Exact identities are redacted in reports.</small></details>`;
}
document.addEventListener('click',event=>{
  if(event.target.closest('[data-show-steps]')){
    const steps=page.querySelector('.breakdown');
    if(steps){steps.open=true; steps.scrollIntoView({block:'nearest'});}
  }
});
function verificationSteps(proof){
  const c=proof.conditions;
  if(!c)return proof.digest&&!proof.parent_only?'<p>Earlier check. Detailed conditions were not recorded. Run a new check for step results.</p>':'';
  const sources=[['Repository','repository'],['Commit','commit'],['Signer','signer'],['Issuer','issuer']];
  return `<details class="breakdown" ${proof.needs_review?'open':''}><summary>Verification steps</summary>`+
    table(['Check','Result','Expected','Observed'],Object.values(proof.steps||{}).map(s=>[esc(s.label),badge(s.status),esc(s.expected||'—'),esc(s.observed||'—')]))+
    `<h3>Conditions used</h3>`+table(['Condition','Value','Taken from'],sources.map(([label,key])=>[label,esc(c[key]||'Missing'),esc(c[key+'_from'])]))+
    `<p>${esc(c.resolution_error||'')} A repository default does not confirm team approval of a specific workflow.</p></details>`;
}
function referenceList(proof){
  const info=proof.checksum_discovery;
  if(!info)return '';
  return `<div class="lookup"><b>Checksum search</b> ${badge(info.status)} ${info.partial?'Some lookups were incomplete.':''}
    <p>${esc(info.reason||'')} ${info.checked_at?iso(info.checked_at):''}</p>
    ${info.references.length?table(['Applies to','Source','Reference SHA-256','Retrieved'],info.references.map(r=>[esc(r.filename),`<a class="link" href="${esc(r.url)}" target="_blank" rel="noreferrer">${esc(r.basis)} ${esc(r.repository)}</a>`,esc(r.value),r.checked_at?iso(r.checked_at):'Unknown'])):''}
    ${info.searches.length?'<details><summary>Search locations</summary>'+table(['Source','Outcome'],info.searches.map(s=>[esc(s.url),esc(s.outcome)+' '+esc(s.reason)]))+'</details>':''}</div>`;
}


function form(){page.innerHTML=title('New scan')+block(`<div class="tabs">${['single','project'].map((a,i)=>`<button class="${mode===a?'active':''}" data-act="${a}">${i?'Project lockfile':'One release'}</button>`).join('')}</div>`+(mode==='single'?`<label>Public package name<input id="pkg" placeholder="psr/log" value="${esc(draft.name||'')}"></label><label>Version or development branch<input id="ver" placeholder="3.0.2" value="${esc(draft.version||'')}"></label>`:`<label>composer.lock<input type="file" id="lock"></label><label>Project composer.json (optional)<input type="file" accept=".json,application/json" id="manifest"><small>Identify direct dependencies and repositories declared by this project.</small></label><p>Selected package and repository names are queried through public Packagist and GitHub APIs.</p><label class="checkline"><input id="dev" type="checkbox" ${cfg.dev===false?'':'checked'}>Include packages-dev</label>`)+`<p id="err" role="alert" class="error"></p><div class="actions">${btn('Review scan','review',true)}${btn('Cancel','home')}</div>`)}

async function readFile(id){const f=$(id).files[0];if(!f)return '';if(f.size>5*1024**2)throw Error('Choose a file under 5 MB.');return f.text()}

async function review(){try{if(mode==='single'){draft={mode,name:$('pkg').value.trim(),version:$('ver').value.trim()};if(!/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/.test(draft.name)||(!/^(dev-[\w./-]+|\d+(?:\.(?:\d+|x))*-dev)$/.test(draft.version)&&!/^v?\d+(\.\d+){1,3}(-?(alpha|beta|rc|patch|pl|a|b|p)\.?\d*)?(\+[0-9a-z-]+(\.[0-9a-z-]+)*)?$/i.test(draft.version)))throw Error('Enter vendor/package and an exact version such as 3.0.2.');selected=[{...draft,g:'Single'}]}else{const raw=await readFile('lock');if(!raw)throw Error('Choose a composer.lock file.');const d=JSON.parse(raw);if(!Array.isArray(d.packages)||!Array.isArray(d['packages-dev']??[]))throw Error('Invalid Composer lockfile.');draft={mode,manifest:await readFile('manifest')};selected=[...d.packages.map(p=>({...p,g:'Production'})),...($('dev').checked?(d['packages-dev']||[]).map(p=>({...p,g:'Development'})):[])];if(selected.some(p=>!p.name||!p.version))throw Error('Every entry needs a name and version.')}if(mode==='project'){
  const lock=JSON.stringify({packages:selected.filter(p=>p.g==='Production'),'packages-dev':selected.filter(p=>p.g==='Development')});
  const reasons=await(await api('/api/preview',post({...draft,lock}))).json();
  selected.forEach((p,i)=>p.skipReason=reasons[i]);
}
go('review')}catch(e){$('err').textContent=e.message}}

function reviewPage(){
  // Preview describes external requests. Eligibility alone says nothing about visibility.
  const rows=selected.map((p,i)=>[
    `<input type="checkbox" class="pick" value="${i}" checked aria-label="Select ${esc(p.name)}">`,
    esc(p.name),esc(p.version),p.g
  ]);
  const exceptions=selected.filter(p=>p.skipReason);
  const reasons=exceptions.length?'<h3>Excluded from public queries</h3>'+table(['Package','Reason'],exceptions.map(p=>[esc(p.name),esc(p.skipReason)])):'';
  page.innerHTML=title('Review scan',mode==='single'?'One public release':draft.manifest?'composer.lock + composer.json':'composer.lock only')+block(
    '<p>Packagist and GitHub may receive selected package names, versions and repository names. Deselect confidential entries before starting. Visibility is unknown until confirmed.</p>'+
    '<label class="checkline"><input id="checkFiles" type="checkbox">Check files for selected packages</label><p>Downloads eligible archives up to 500 MB each and searches GitHub for signed evidence by file hash.</p>'+
    '<label class="checkline"><input id="pickAll" type="checkbox" checked>Select all packages</label>'+
    '<p id="preview" role="status"></p>'+reasons+table(['Select','Package','Version','Group'],rows)+
    `<div class="actions">${btn('Start scan','start',true)}${btn('Back','new')}</div>`);
  // Keep selection and automatic exclusions distinct before sending the scan.
  const boxes=[...page.querySelectorAll('.pick')];
  function countSelected(){
    const picks=boxes.filter(box=>box.checked);
    const skipped=picks.filter(box=>selected[+box.value].skipReason).length;
    $('pickAll').checked=picks.length===boxes.length && boxes.length>0;
    $('pickAll').indeterminate=picks.length>0 && picks.length<boxes.length;
    $('preview').textContent=`${picks.length-skipped} selected for online lookup · ${skipped} selected but skipped · ${boxes.length-picks.length} deselected`;
  }
  $('pickAll').onchange=()=>{
    boxes.forEach(box=>box.checked=$('pickAll').checked);
    countSelected();
  };
  boxes.forEach(box=>box.onchange=countSelected);
  countSelected();
}

async function run(sample){let body={...draft,check_files:!!$('checkFiles')?.checked};if(sample)body={mode:sample};else{const picks=[...document.querySelectorAll('.pick:checked')].map(x=>selected[+x.value]);if(selected.length&&!picks.length)return msg('Select a package to continue.');if(mode==='project')body.lock=JSON.stringify({packages:picks.filter(p=>p.g==='Production'),'packages-dev':picks.filter(p=>p.g==='Development')})}

controller=new AbortController();page.innerHTML=title('Scanning')+block(`<h2>Checking packages…</h2><progress id="bar"></progress><p id="step" role="status">Preparing targets</p>${btn('Cancel scan','cancel')}`);try{const stream=(await api('/api/scan',{...post(body),signal:controller.signal})).body.pipeThrough(new TextDecoderStream()).getReader();let buffer='',doneReport;while(true){const v=await stream.read();if(v.done)break;buffer+=v.value;const lines=buffer.split('\n');buffer=lines.pop();for(const l of lines){const x=JSON.parse(l);if(x.report)doneReport=x.report;else if($('bar')){$('bar').max=x.total||1;$('bar').value=x.done;$('step').textContent=`${x.done} of ${x.total} ${x.phase==='files'?'file checks processed':'package records checked'}`}}}if(!doneReport)throw Error('Scan interrupted. Please retry.');report=doneReport;go('results/'+report.id)}catch(e){if(e.name!=='AbortError'){msg(e.message);go('new')}}finally{controller=null}}

// Filter the saved findings that are also used by history and export.

function results(){window.scrollTo(0,0);

  const counts=report.coverage;

  const columns=['source','download','artifact'];

  const filters=columns.map(key=>{

    const values=[...new Set(report.items.map(p=>p.review[key]))];

    return `<label>${key==='artifact'?'File evidence':key}<select id="${key}"><option value="">All</option>${values.map(option).join('')}</select></label>`;

  }).join('');

  page.innerHTML=title('Scan results',esc(report.title)+' · '+iso(report.started))+

    block(`<h2>${counts.review} of ${counts.packages} packages to review</h2><p>${counts.incomplete} with incomplete checks</p>`+coverage(counts))+

    `<div class="actions"><input id="search" aria-label="Search packages" placeholder="Search packages">${filters}<label>Group<select id="group"><option value="">All</option>${['Production','Development','Single'].map(option).join('')}</select></label><label><input type="checkbox" id="flag">Needs review only</label>${btn('Export report','export',true)}</div><div id="rows" class="panel"></div>`;

  // Render matching packages with stable indexes into the original report.

  function update(){

    const rows=report.items.flatMap((p,i)=>{

      if(!p.name.toLowerCase().includes($('search').value.toLowerCase()) || ($('flag').checked&&!p.review.needs_review) || ($('group').value&&$('group').value!==p.group) || columns.some(k=>$(k).value&&$(k).value!==p.review[k]))return [];

      const fileButton=p.references==='Skipped'?badge('Skipped'):`<button class="file-link ${p.review.file_failures.length?'issue':''}" data-act="file:${i}">${esc(p.review.artifact==='Not checked'?'Check file':p.review.artifact)} →</button>`;
      return [[esc(p.name)+' '+esc(p.version),badge(p.review.source)+(p.references==='Skipped'||p.review.source==='Partial match'?'<small class="skip-reason">'+esc(p.review.scope)+'</small>':''),badge(p.review.download),fileButton,btn('View','detail:'+i)]];

    });

    $('rows').innerHTML=rows.length?table(['Package','Source','Download source','File evidence','Details'],rows):'No matching packages.';

  }

  [...columns,'flag','search','group'].forEach(id=>$(id).oninput=update);

  update();

}

function option(s){return `<option>${esc(s)}</option>`}

// Display the observed repository, branch and registry distribution alongside each comparison.

function collectionDetails(evidence) {

  const rows = evidence.filter(item => item.dist).map(item => [

    esc(item.source), esc(item.repository || 'Not recorded'), esc(item.branch || item.tag || '—'), esc(item.dist?.url || 'Not recorded'), esc(item.dist?.reference || 'Not recorded')

  ]);

  return rows.length ? '<h3>Distribution metadata from Packagist</h3>'+table(['Source','Repository', 'Branch or release', 'Registry download URL', 'Distribution reference'], rows) : '';

}

// Emphasise both values when a comparison found a genuine difference.
function findingRow(f){
  const different=f.status==='Different'||f.status==='Conflict';
  const value=v=>different?'<strong class="difference">'+esc(v??'—')+'</strong>':esc(v??'—');
  return ['<div class="comparison-label">'+esc(f.rule)+' · '+esc(f.check)+'</div>'+(f.reason||f.resolution?.url?'<details class="comparison-basis"><summary>Comparison basis</summary>'+(f.reason?'<p>'+esc(f.reason)+'</p>':'')+(f.resolution?.url?'<p class="comparison-source">Source: '+esc(f.resolution.url)+'<br>Observed: '+esc(f.resolution.checked||'Not recorded')+'</p>':'')+'</details>':''),badge(f.status),value(f.left),value(f.right)];
}

function details(){$('toast').hidden=true;window.scrollTo(0,0);const p=report.items[detail],proof=[p.proof,...(p.previous_proofs||[]).slice().reverse()][fileIndex]||p.proof;page.innerHTML=btn('← Back to scan results','results/'+report.id)+title('Package details',esc(p.name)+' · '+esc(p.version)+' · '+esc(p.group)+(p.relation&&p.relation!=='—'?' · '+esc(p.relation):''))+block(`<div class="tabs">${['References','Distribution','Provenance'].map(t=>`<button class="${t===tab?'active':''}" data-act="tab:${t}">${t}</button>`).join('')}</div>`+(tab==='References'?`<h2>Reference result　${badge(p.review.source)}</h2><p class="scope">${esc(p.review.scope)}</p>${table(['Source','Repository / ID','Version / tag / branch','Lookup status','Reference field','Resolved commit','Time'],p.evidence.map(e=>[e.url?`<a class="link" href="${esc(e.url)}" target="_blank" rel="noreferrer">${e.source}</a>`:e.source,esc(e.repository||'Unknown')+(e.repository_id?'<small>ID '+esc(e.repository_id)+'</small>':'')+(e.repository_identity_reason?'<small>'+esc(e.repository_identity_reason)+'</small>':''),esc(e.branch||e.tag||p.version),esc(e.availability||'')+(e.reason?'<small class="skip-reason">'+esc(e.reason==='Record not found.'?'Record missing or inaccessible. Repository visibility unknown.':e.reason)+'</small>':''),'<span class="field-name">'+esc(e.reference_field||'Git tag / branch')+'</span>',p.references==='Conflict'&&e.commit?'<strong class="difference">'+esc(e.commit)+'</strong>':esc(e.commit||'—'),iso(e.checked)]))}<h3>Reference comparisons</h3>${table(['Compared sources','Classification','Repositories','Commit references','Basis'],(p.pairs||[]).map(c=>[esc(c.pair),esc(c.rule)+" · "+esc(({R2:'Release',R3:'Branch',R1:'Repository',R7:'Availability'})[c.rule])+'<br>'+badge(c.outcome),esc(c.left_repository||'Unknown')+'<br>'+esc(c.right_repository||'Unknown'),esc(c.left_commit||'Unavailable')+'<br>'+esc(c.right_commit||'Unavailable'),esc(c.reason)+(c.identity_basis?'<small>'+esc(c.identity_basis)+'</small>':'')]))}${p.group==='Single'?'<p>This one-release scan has no project lockfile. Packagist and GitHub reference observations are shown above.</p>':table(["Compared fields","Result","First value","Second value"],p.review.findings.map(findingRow))}${p.review.gaps.length?'<h3>R7 · Coverage gaps</h3>'+p.review.gaps.map(reason=>`<p>${esc(reason)}</p>`).join(''):''}${p.relationship?`<h3>GitHub relationship</h3><p>${esc(p.relationship.selected)} compared with ${esc(p.relationship.upstream)} · ${iso(p.relationship.checked)}</p><p>${esc(p.relationship.reason)} Team approval is unknown.</p>`:""}${p.project_context ? `<h3>Project configuration and download</h3><p>${esc(p.project_context)}</p>` : ""}`: filePicker(p)+filePage(p,proof)))+btn('Back to results','results/'+report.id)}

async function checkProof(){const a=$('artifact').files[0],b=$('bundle')?.files[0];if(!a)return msg('Choose an artifact.');report=await(await api(`/api/proof/${report.id}/${detail}`,{method:'POST',headers:{'x-discover':$('discover')?.checked?'1':'0','x-composight':'1','x-artifact-name':encodeURIComponent(a.name),'x-build-repo':($('buildrepo')?.value||''),'x-build-commit':($('buildcommit')?.value||''),'x-artifact-size':a.size,'x-expected':($('expected')?.value||''),'x-identity':($('identity')?.value||''),'x-issuer':($('issuer')?.value||'')},body:new Blob(b?[a,b]:[a])})).json();if(b)tab='Provenance';fileIndex=0;details()}
// Keep file integrity and signed build evidence tied to the displayed file.
let fileIndex=0;
function filePicker(item){
  const files=[item.proof,...(item.previous_proofs||[]).slice().reverse()];
  if(files.length<2)return '';
  return '<label>Saved file check<select id="fileHistory">'+files.map((f,i)=>
    `<option value="${i}" ${i===fileIndex?'selected':''}>${f.needs_review?'Review · ':''}${esc(f.filename||'Archive attempt')} · ${esc(f.checked_at?iso(f.checked_at):'Earlier check')} · ${esc(f.digest?.slice(0,12))} · ${esc(f.display?.summary||f.status)}</option>`
  ).join('')+'</select></label>';
}
document.addEventListener('change',event=>{
  if(event.target.id==='fileHistory'){
    fileIndex=Number(event.target.value);
    details();
  }
});
function filePage(item, proof){
  const record=item.lock_record?.raw?.dist || item.registry_record?.raw?.dist || {};
  const file=proof.digest
    ? `<p>${esc(proof.filename)} · ${proof.size} bytes · ${proof.artifact_url?'Recorded archive':'User upload'}</p><pre>${esc(proof.digest)}</pre>`
    : '<p>No file checked yet.</p>';
  // Link the saved retrieval URL only when it uses an ordinary HTTPS address.
  let origin='Uploaded from your device';
  if(proof.container) origin='File inside uploaded ZIP';
  else if(proof.artifact_url){
    try {
      const url=new URL(proof.artifact_url);
      origin=url.protocol==='https:'&&!url.username&&!url.password
        ? 'Recorded download URL: <a href="'+esc(url.href)+'" target="_blank" rel="noreferrer">'+esc(url.href)+'</a>'
        : 'Recorded download URL: '+esc(proof.artifact_url);
    } catch { origin='Recorded download URL: '+esc(proof.artifact_url); }
  }
  const lookup=btn('Download recorded archive and check provenance','auto-proof',true);
  const upload='<label>File (up to 500 MB)<input type="file" id="artifact"></label>';
  if(item.references==='Skipped')return file+'<p>'+esc(item.explanation)+'</p>';
  if(tab==='Distribution'){
    const rows=item.review.findings.filter(f=>f.rule!=='R1').map(findingRow);
    // A one-release scan has no lockfile fields to compare.
    const comparison=table(['Comparison','Result','First value','Second value'],rows);
    const metadata=`<h2>Download source records ${badge(item.review.download)}</h2>
      ${collectionDetails(item.evidence)}
      ${item.lock_record?.raw?.dist?.url?`<p>Lockfile download · ${esc(record.url)}</p>`:''}
      ${comparison}
`;
    const digest=`<h2>Selected file hash ${badge(proof.display?.digest||'Not calculated')}</h2>
      ${proof.digest ? `<p><strong>File:</strong> ${esc(proof.filename||'Unnamed file')}<br><strong>Checked:</strong> ${proof.checked_at?iso(proof.checked_at):"Time not recorded"}<br><strong>Size:</strong> ${esc(proof.size)} bytes<br><strong>Obtained from:</strong> ${origin}</p>` : '<p>No file has been checked yet.</p>'}
      ${proof.digest?`<section class="hash-comparison ${proof.expected?(proof.digest_status==='Digest match'?'hash-match':'hash-mismatch'):''}" aria-label="SHA-256 comparison"><h3>${proof.expected?(proof.digest_status==='Digest match'?'✓ SHA-256 values match':'SHA-256 values differ'):'Calculated file SHA-256'}</h3><div class="hash-values"><div><strong>Calculated SHA-256</strong><pre>${esc(proof.digest)}</pre><p>Calculated from the selected file.</p></div>${proof.expected?`<div><strong>Reference SHA-256</strong><pre>${esc(proof.expected)}</pre><p>${esc(proof.expected_source||'Source not recorded')} · ${esc(proof.filename)} · ${proof.reference_at?iso(proof.reference_at):'Time not recorded'}</p></div>`:''}</div></section>`:''}
      ${proof.digest ? `<p>${proof.expected ? (proof.digest_status==='Digest match'?'The calculated hash matches the reference shown above.':'The calculated hash differs from the reference shown above.') : 'Calculated only. No single applicable SHA-256 reference was used.'}</p>` : ''}
      ${referenceList(proof)}`;
    const uploadForm=`<h3>Check a local file</h3>${upload}
      <label>Expected SHA-256 (optional)<input id="expected"></label><small>Leave blank to search supported sources for this exact filename and version. A hash alone does not verify a file.</small>${btn('Check file hash','proof',true)}`;
    return proof.digest?digest+uploadForm+metadata:metadata+digest+uploadForm;
  }
  // A plain file signature does not contain a statement about a build process.
  // Use backend labels shared with history and exports; found evidence is not a verified result.
  const labels=proof.display||{signature:'Not checked',provenance:'Not checked'};
  return `<h2>File evidence</h2>
    <div class="verification-summary" aria-label="Verification outcomes">
      <button class="verification-outcome" type="button" data-show-steps ${proof.conditions?'':'disabled'}><strong>Signature</strong>${badge(labels.signature)}</button>
      <button class="verification-outcome" type="button" data-show-steps ${proof.conditions?'':'disabled'}><strong>Build provenance</strong>${badge(labels.provenance)}</button>
    </div>
    ${proof.digest_status==='Digest mismatch'||proof.checksum_discovery?.status==='Conflicting references'?'<p class="difference">Checksum needs review. Open Distribution for the reference values.</p>':''}
    ${verificationSteps(proof)}
    <section class="evidence-section"><h3>Checked file</h3>
      ${proof.digest?`<p class="checked-filename">${esc(proof.filename||'Unnamed file')}</p><dl class="evidence-facts"><dt>Checked</dt><dd>${proof.checked_at?iso(proof.checked_at):"Time not recorded"}</dd><dt>Size</dt><dd>${esc(proof.size)} bytes</dd><dt>Origin</dt><dd>${origin}</dd></dl><label>File SHA-256</label><pre class="evidence-hash">${esc(proof.digest)}</pre>`:'<p>No file checked yet.</p>'}
      <p class="evidence-note">${esc(proof.retrieval_status||'')}</p><p>${esc(proof.reason)}</p>
    </section>
    ${proof.container?'<p>Inside '+esc(proof.container.filename)+' → '+esc(proof.container.member)+'</p><p>Parent ZIP SHA-256</p><pre>'+esc(proof.container.digest)+'</pre>':''}
    ${proof.bundle?attestationView(proof):''}
    ${proof.searches?.length?table(['Repository searched','Location','Outcome'],proof.searches.map(s=>[esc(s.repository),esc(s.url||s.location||'Not recorded'),esc(s.status)+(s.reason?'<small>'+esc(s.reason)+'</small>':'')])):''}
    ${advanced()}${proof.bundle?'':attestationView(proof)}
    <section class="evidence-section"><h3>Check the package download</h3><p>Downloads the entire archive recorded for this package and checks evidence for its bytes.</p>${lookup}</section>
    <h3>Check an uploaded file</h3><p>Select a ZIP, PHAR or another file. The whole selected file is checked.</p>${upload}
    <label>Sigstore bundle (optional)<input type="file" id="bundle"></label>
    <label class="checkline"><input type="checkbox" id="discover" checked>Find signed evidence for this uploaded file automatically</label>
    <p>Search locations can include other repositories. Only the expected source can pass the build check.</p>
${btn('Verify uploaded file','proof',true)}<section id="zip-inspect">${zipMemberForm()}</section>`;
}
// ZIP selection is kept in this page session; the server holds a temporary copy.
let zipSelection=null;
function zipMemberForm(){
  const selected=zipSelection?.scan===report.id&&zipSelection?.package===detail?zipSelection:null;
  return '<h3>Check a file inside a ZIP</h3><p>List the ZIP contents, then choose one inner file to verify separately.</p><label>ZIP archive (up to 500 MB)<input type="file" id="zipFile" accept=".zip"></label>'+
    btn('List files inside ZIP','list-zip')+
    (selected?'<label>File inside '+esc(selected.filename)+'<select id="zipMember">'+selected.entries.filter(e=>e.selectable).map(e=>
      '<option value="'+e.index+'">'+esc(e.name)+' · '+e.size+' bytes</option>').join('')+'</select></label>'+
      btn('Find and verify evidence for selected file','check-member',true):'')+
    '<p>The parent ZIP and chosen file receive separate hashes. ZIP uploads expire after one hour.</p>';
}
document.addEventListener('click',async event=>{
  const action=event.target.closest('[data-act]')?.dataset.act;
  if(!['list-zip','check-member'].includes(action))return;
  try{
    const base='/api/archive/'+report.id+'/'+detail;
    if(action==='list-zip'){
      const file=$('zipFile').files[0];
      if(!file)return msg('Choose a ZIP first.');
      msg('Uploading ZIP and listing files…');
      const data=await(await api(base,{method:'POST',headers:{'x-composight':'1','x-artifact-name':encodeURIComponent(file.name)},body:file})).json();
      if(base!=='/api/archive/'+report.id+'/'+detail||!$('zip-inspect'))return;
      zipSelection={...data,scan:report.id,package:detail};
      $('zip-inspect').innerHTML=zipMemberForm();
      $('zipMember').focus();
      return;
    }else{
      if(!$('zipMember').value)return msg('Choose an eligible file.');
      msg('Checking selected file and searching for signed evidence…');
      report=await(await api(base+'/check',post({token:zipSelection.token,member:Number($('zipMember').value),...verificationOptions()}))).json();
      fileIndex=0;
    }
    details();
  }catch(error){msg(error.message)}
});
// Keep decoded claims and the original bundle available for the selected file check.
function attestationView(proof){
  const base='/api/evidence/'+report.id+'/'+detail+'?check='+fileIndex;
  if(!proof.bundle)return proof.digest
    ? btn('Retrieve and view signed evidence','evidence')
    : '';
  const statement=proof.statement;
  const workflow=statement?.predicate?.buildDefinition?.externalParameters?.workflow;
  return '<h3>Attestation evidence</h3>'+
    (workflow?'<dl class="evidence-facts"><dt>Statement repository</dt><dd>'+esc(workflow.repository)+'</dd><dt>Workflow file</dt><dd>'+esc(workflow.path)+'</dd><dt>Workflow reference</dt><dd>'+esc(workflow.ref)+'</dd></dl>':'')+
    '<div class="actions">'+
    (statement?'<a class="button" href="'+base+'&kind=statement" target="_blank" rel="noopener">View signed statement JSON</a>':'')+
    '<a class="button" href="'+base+'&kind=bundle" target="_blank" rel="noopener">View Sigstore bundle JSON</a></div>'+
    (statement?'<details><summary>Read statement on this page</summary><pre>'+esc(JSON.stringify(statement,null,2))+'</pre></details>':'');
}
document.addEventListener('click',async event=>{
  if(event.target.closest('[data-act]')?.dataset.act!=='evidence')return;
  try{
    msg('Retrieving evidence for the saved file digest…');
    report=await(await api('/api/evidence/'+report.id+'/'+detail,post({check:fileIndex,...verificationOptions()}))).json();
    fileIndex=0;
    details();
  }catch(error){msg(error.message)}
});
// Retrieve the recorded archive and search GitHub for its attestation.
async function checkAutomatic(){const options=verificationOptions();msg('Retrieving archive and checking GitHub…');report=await(await api(`/api/proof-auto/${report.id}/${detail}`,post(options))).json();tab='Provenance';fileIndex=0;details()}

function exportPage(){page.innerHTML=title('Export report')+block(`<label>Report format<select id="format">${['json','md','pdf'].map(option)}</select></label><h3>Report preview</h3><p>${esc(report.title)} · ${report.items.length} packages</p>${table(['Package','Source','Download','File evidence'],report.items.slice(0,5).map(p=>[esc(p.name),badge(p.review.source),badge(p.review.download),badge(p.review.artifact)]))}<div class="actions">${btn('Generate report','download',true)}${btn('Cancel','results/'+report.id)}</div>`);$('format').value=cfg.format||'pdf'}

async function route(){const [view,id]=location.hash.slice(1).split('/');document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+(view||'home')));if(controller)controller.abort();try{if(!view||['home','history'].includes(view)){history=await(await api('/api/history')).json();if(view==='history'){page.innerHTML=title('Scan history')+block('<input id="query" placeholder="Search scans…" aria-label="Search scans"><div id="list"></div>');$('query').oninput=()=>{$('list').innerHTML=histories(history.filter(r=>r.title.toLowerCase().includes($('query').value.toLowerCase())))};$('query').oninput()}else home()}else if(view==='settings'){page.innerHTML=title('Settings')+block(tokenSettings())+block(`<h2>General</h2><label class="checkline"><input id="defaultDev" type="checkbox" ${cfg.dev===false?'':'checked'}>Include development packages by default</label><label>Default report format<select id="fmt">${['pdf','md','json'].map(option)}</select></label><p>Lockfile limit 5 MB · Artifact limit 500 MB · Review selected packages before public queries.</p><div class="actions">${btn('Save settings','save',true)}${btn('Clear public response cache','cache')}</div>`);$('fmt').value=cfg.format||'pdf'}else if(view==='review'&&draft.mode)reviewPage();else if(view==='results'&&id){report=await(await api('/api/report/'+encodeURIComponent(id))).json();results()}else form()}catch(e){page.textContent=e.message}}

// Credentials go directly to local process memory and expire on server restart.
function tokenSettings(){
  return '<h2>GitHub API access</h2><label>Personal access token<input id="github-token" type="password" autocomplete="off"></label><p>Use public repository access. The token lasts until COMPOSIGHT stops.</p><div class="actions"><button class="button" id="use-token">Use token</button><button class="button" id="forget-token">Remove token</button></div>';
}
document.addEventListener('click',async event=>{
  const action=event.target.id;
  if(action!=='use-token' && action!=='forget-token')return;
  const input=$('github-token');
  const value=action==='use-token'?input.value.trim():'';
  if(action==='use-token'&&!value)return msg('Enter a token first.');
  try{
    await api('/api/github-token',{method:'POST',headers:{'x-composight':'1'},body:value});
    input.value='';
    msg(value?'Token set for this session':'Token removed');
  }catch(error){msg(error.message)}
});

document.addEventListener('click',async e=>{const a=e.target.closest('[data-act]')?.dataset.act;if(!a||['list-zip','check-member','evidence'].includes(a))return;try{if(a==='single'||a==='project'){mode=a;go('new')}else if(a==='review')await review();else if(a==='start')await run();else if(a==='cancel'){controller?.abort();go('new')}else if(a.startsWith('view:'))go('results/'+a.slice(5));else if(a.startsWith('file:')){detail=+a.slice(5);const item=report.items[detail];fileIndex=item.review.first_review;const f=[item.proof,...(item.previous_proofs||[]).slice().reverse()][fileIndex];tab=f.digest&&(f.digest_status==='Digest mismatch'||f.checksum_discovery?.status==='Conflicting references'||(!f.bundle&&!f.retrieval_status))?'Distribution':'Provenance';details()}else if(a.startsWith('detail:')){fileIndex=0;detail=+a.slice(7);tab='References';details()}else if(a.startsWith('tab:')){tab=a.slice(4);details()}else if(a==='export')exportPage();else if(a==='download')location.href=`/api/export/${report.id}/${$('format').value}`;else if(a==='proof')await checkProof();else if(a==='auto-proof')await checkAutomatic();else if(a==='save'){cfg={dev:$('defaultDev').checked,format:$('fmt').value};localStorage.setItem('composight-options',JSON.stringify(cfg));msg('Settings saved')}else if(a==='cache'){if(confirm('Clear cached public responses?')){await api('/api/cache/clear',post({}));msg('Cache cleared')}}else go(a)}catch(err){msg(err.message)}});window.onhashchange=route;route()})();

