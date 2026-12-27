(()=>{const $=id=>document.getElementById(id), page=$('page'),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

let history=[],mode='single',draft={},selected=[],report,controller,detail=0,tab='References',cfg=JSON.parse(localStorage.getItem('composight-options')||'{}');

const btn=(label,act,blue=false)=>`<button class="button ${blue?'blue':''}" data-act="${act}">${label}</button>`, title=(s,p='')=>`<div class="intro"><div><h1>${s}</h1><p>${p}</p></div></div>`, block=s=>`<div class="panel">${s}</div>`, table=(cols,rows)=>`<div class="scroll"><table><thead><tr>${cols.map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`,badge=s=>`<span class="pill ${s==='Match'||s==='Verified'||s==='Provenance verified'?'ok':['Conflict','Failed','Different','Different repository','Branch differs','Verification failed','Digest mismatch','Conditions not met'].includes(s)?'bad':''}">${esc(s)}</span>`,go=r=>{if(location.hash==='#'+r)route();else location.hash=r},iso=t=>new Date(t).toLocaleString(),api=async(url,opts)=>{const res=await fetch(url,opts);if(!res.ok)throw Error((await res.json()).detail||'Request failed');return res},post=(body)=>({method:'POST',headers:{'Content-Type':'application/json','x-composight':'1'},body:JSON.stringify(body)}),msg=s=>{const t=$('toast');t.textContent=s;t.hidden=false;setTimeout(()=>t.hidden=true,4000)};

function histories(rows){return rows.length?table(['Date','Scan','Review status','Open'],rows.map(r=>[iso(r.started),esc(r.title),badge(r.outcome),btn('View','view:'+r.id)])):'<div class="empty"><h3>No scans yet</h3><p>Your completed scans will appear here.</p></div>'}

function home(){page.innerHTML=title('Home','Your local Composer verification workspace.')+`<div class="stats">${[['Scans',history.length],['Completed',history.length],['Needs review',history.filter(r=>r.coverage.review>0).length]].map(([s,n])=>`<div class="panel stat">${s}<b>${n}</b></div>`).join('')}</div>`+block('<h2>Start a check</h2><div class="choices actions">'+[['single','One release','Look up a public package and an exact version.','◇'],['project','Project lockfile','Inspect the dependencies recorded in composer.lock.','▤']].map(([a,b,c,d])=>`<button class="choice panel" data-act="${a}"><span class="fileicon">${d}</span><b>${b} →</b><p>${c}</p></button>`).join('')+'</div>')+block(`<div class="line"><h2>Recent scans</h2><a class="link" href="#history">View history →</a></div>${histories(history.slice(0,4))}`)}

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
    '<label class="checkline"><input id="pickAll" type="checkbox" checked>Select all packages</label>'+
    '<p id="preview" role="status"></p>'+reasons+table(['Select','Package','Version','Group'],rows)+
    `<label class="checkline"><input type="checkbox" id="bulk">Check files for all selected packages</label><p>Downloads supported public GitHub archives (up to 500 MB each) and queries GitHub by file digest. Skipped entries are excluded. Results are saved as each check finishes.</p><div class="actions">${btn('Start scan','start',true)}${btn('Back','new')}</div>`);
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

async function run(sample){let body={...draft,check_files:$('bulk')?.checked===true};if(sample)body={mode:sample};else{const picks=[...document.querySelectorAll('.pick:checked')].map(x=>selected[+x.value]);if(selected.length&&!picks.length)return msg('Select a package to continue.');if(mode==='project')body.lock=JSON.stringify({packages:picks.filter(p=>p.g==='Production'),'packages-dev':picks.filter(p=>p.g==='Development')})}

controller=new AbortController();page.innerHTML=title('Scanning')+block(`<h2>Checking packages…</h2><progress id="bar"></progress><p id="step" role="status">Preparing targets</p>${btn('Cancel scan','cancel')}`);try{const stream=(await api('/api/scan',{...post(body),signal:controller.signal})).body.pipeThrough(new TextDecoderStream()).getReader();let buffer='',doneReport;while(true){const v=await stream.read();if(v.done)break;buffer+=v.value;const lines=buffer.split('\n');buffer=lines.pop();for(const l of lines){const x=JSON.parse(l);if(x.report)doneReport=x.report;else if($('bar')){$('bar').max=x.total||1;$('bar').value=x.done;$('step').textContent=`${x.done} of ${x.total} ${x.phase==='files'?'file checks processed':'package records checked'}`}}}if(!doneReport)throw Error('Scan interrupted. Please retry.');report=doneReport;go('results/'+report.id)}catch(e){if(e.name!=='AbortError'){msg(e.message);go('new')}}finally{controller=null}}

// Filter the saved findings that are also used by history and export.

function results(){

  const counts=report.coverage;

  const columns=['source','download','artifact'];

  const filters=columns.map(key=>{

    const values=[...new Set(report.items.map(p=>p.review[key]))];

    return `<label>${key}<select id="${key}"><option value="">All</option>${values.map(option).join('')}</select></label>`;

  }).join('');

  page.innerHTML=title('Scan results',esc(report.title)+' · '+iso(report.started))+

    block(`<b>${counts.review} of ${counts.packages} packages need review</b><p>Source compared: ${counts.source_compared} · Download compared: ${counts.download_compared} · Artifact supplied: ${counts.artifact_supplied}</p>`)+

    `<div class="actions"><input id="search" aria-label="Search packages" placeholder="Search packages">${filters}<label>Group<select id="group"><option value="">All</option>${['Production','Development','Single'].map(option).join('')}</select></label><label><input type="checkbox" id="flag">Needs review only</label>${btn('Export report','export',true)}</div><div id="rows" class="panel"></div>`;

  // Render matching packages with stable indexes into the original report.

  function update(){

    const rows=report.items.flatMap((p,i)=>{

      if(!p.name.toLowerCase().includes($('search').value.toLowerCase()) || ($('flag').checked&&!p.review.needs_review) || ($('group').value&&$('group').value!==p.group) || columns.some(k=>$(k).value&&$(k).value!==p.review[k]))return [];

return [[esc(p.name)+' '+esc(p.version),...columns.map(k=>k==='artifact'&&p.review[k]==='Not checked'?btn('Check file','file:'+i):badge(p.review[k])+(k==='source'&&p.references==='Skipped'?`<small class="skip-reason">${esc(p.explanation)}</small>`:'')+(k==='artifact'&&p.previous_proofs?.length?`<small>${p.previous_proofs.length+1} checks · latest shown</small>`:'')),btn('View','detail:'+i)]];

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
  return [esc(f.check),badge(f.status),value(f.left),value(f.right)];
}

function details(){const p=report.items[detail],proof=[p.proof,...(p.previous_proofs||[]).slice().reverse()][fileIndex]||p.proof;page.innerHTML=btn('← Back to scan results','results/'+report.id)+title('Package details',esc(p.name)+' · '+esc(p.version)+' · '+esc(p.group)+' · '+esc(p.relation))+block(`<div class="tabs">${['References','Distribution','Provenance'].map(t=>`<button class="${t===tab?'active':''}" data-act="tab:${t}">${t}</button>`).join('')}</div>`+(tab==='References'?`<h2>Reference result　${badge(p.review.source)}</h2>${table(['Source','Repository / ID','Version / tag / branch','Lookup status','Reference field','Resolved commit','Time'],p.evidence.map(e=>[e.url?`<a class="link" href="${esc(e.url)}" target="_blank" rel="noreferrer">${e.source}</a>`:e.source,esc(e.repository||'Unknown')+'<br>'+esc(e.repository_id??'ID not checked')+(e.repository_identity_reason?'<small>'+esc(e.repository_identity_reason)+'</small>':''),esc(e.branch||e.tag||p.version),esc(e.availability||'')+(e.reason?'<small class="skip-reason">'+esc(e.reason==='Record not found.'?'Record missing or inaccessible. Repository visibility unknown.':e.reason)+'</small>':''),esc(e.reference_field||'Git tag / branch'),p.references==='Conflict'&&e.commit?'<strong class="difference">'+esc(e.commit)+'</strong>':esc(e.commit||'—'),iso(e.checked)]))}${collectionDetails(p.evidence)}<h3>Reference comparisons</h3>${table(['Compared sources','Classification','Repositories','Commit references','Basis'],(p.pairs||[]).map(c=>[esc(c.pair),esc(c.kind||c.outcome)+'<br>'+badge(c.outcome),esc(c.left_repository||'Unknown')+'<br>'+esc(c.right_repository||'Unknown'),esc(c.left_commit||'Unavailable')+'<br>'+esc(c.right_commit||'Unavailable'),esc(c.reason)]))}${p.group==='Single'?'<p>This one-release scan has no project lockfile. Packagist and GitHub reference observations are shown above.</p>':table(["Compared fields","Result","First value","Second value"],p.review.findings.map(findingRow))}${p.group==='Single'?'':(p.review.gaps||[]).map(reason=>`<p>${esc(reason)}</p>`).join("")}${p.relationship?`<h3>GitHub relationship</h3><p>${esc(p.relationship.selected)} compared with ${esc(p.relationship.upstream)} · ${iso(p.relationship.checked)}</p><p>${esc(p.relationship.reason)} Team approval is unknown.</p>`:""}<h3>Explanation</h3><p>${esc(p.explanation)}</p>${p.project_context ? `<h3>Project configuration and download</h3><p>${esc(p.project_context)}</p>` : ""}`: filePicker(p)+filePage(p,proof)))+btn('Back to results','results/'+report.id)}

async function checkProof(){const a=$('artifact').files[0],b=$('bundle')?.files[0];if(!a)return msg('Choose an artifact.');report=await(await api(`/api/proof/${report.id}/${detail}`,{method:'POST',headers:{'x-discover':$('discover')?.checked?'1':'0','x-composight':'1','x-artifact-name':encodeURIComponent(a.name),'x-build-repo':($('buildrepo')?.value||''),'x-build-commit':($('buildcommit')?.value||''),'x-artifact-size':a.size,'x-expected':($('expected')?.value||''),'x-identity':($('identity')?.value||''),'x-issuer':($('issuer')?.value||'')},body:new Blob(b?[a,b]:[a])})).json();if(b)tab='Provenance';fileIndex=0;details()}
// Keep file integrity and signed build evidence tied to the displayed file.
let fileIndex=0;
function filePicker(item){
  const files=[item.proof,...(item.previous_proofs||[]).slice().reverse()];
  if(files.length<2)return '';
  return '<label>Saved file check<select id="fileHistory">'+files.map((f,i)=>
    `<option value="${i}" ${i===fileIndex?'selected':''}>${esc(f.filename||'Archive attempt')} · ${esc(f.checked_at||'Earlier check')} · ${esc(f.digest?.slice(0,12))} · ${esc(f.display?.summary||f.status)}</option>`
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
    const rows=item.review.findings.slice(1).map(findingRow);
    // A one-release scan has no lockfile fields to compare.
    const comparison=item.group==='Single'?'<p>No project lockfile was supplied. The address above comes from Packagist. GitHub archive reference checks are shown under References.</p>':table(['Comparison','Result','First value','Second value'],rows);
    return `<h2>Download source records ${badge(item.review.download)}</h2>
      <p>These comparisons describe recorded addresses and references.</p>
      <p>${esc(record.url||'No download URL recorded.')}</p>
      ${comparison}
      <h3>Selected file hash ${badge(proof.display?.digest||'Not calculated')}</h3>
      ${proof.digest ? `<p><strong>File:</strong> ${esc(proof.filename||'Unnamed file')}<br><strong>Size:</strong> ${esc(proof.size)} bytes<br><strong>Obtained from:</strong> ${origin}</p><p>Calculated SHA-256</p><pre>${esc(proof.digest)}</pre>` : '<p>No file has been checked yet.</p>'}
      ${proof.expected?'<p>Reference SHA-256</p><pre>'+esc(proof.expected)+'</pre>':''}
      ${proof.digest ? `<p>${proof.expected ? (proof.digest_status==='Digest match'?'The calculated hash matches the reference shown above.':'The calculated hash differs from the reference shown above.') : 'A hash was calculated. No reference hash was supplied for comparison.'}</p>` : ''}
      ${proof.checksum_discovery?'<p>Automatic checksum lookup: '+esc(proof.checksum_discovery.status)+'</p>'+table(['Source','Outcome'],proof.checksum_discovery.searches.map(s=>[esc(s.url),esc(s.outcome)+(s.reason?'<small>'+esc(s.reason)+'</small>':'')]))+proof.checksum_discovery.references.map(r=>'<p>'+esc(r.basis)+' <a href="'+esc(r.url)+'" target="_blank" rel="noreferrer">View reference</a></p>').join(''):''}
      <p>The Provenance tab shows signed evidence checks for the selected file.</p>
      <h3>Check a local file</h3>${upload}
      <label>Expected SHA-256 (optional)<input id="expected"></label><small>Obtain this value from a source you trust for this exact file.</small>${btn('Check file hash','proof')}`;
  }
  // A plain file signature does not contain a statement about a build process.
  // Use backend labels shared with history and exports; found evidence is not a verified result.
  const labels=proof.display||{signature:'Not checked',provenance:'Not checked'};
  return `<h2>File evidence</h2>
    <div class="verification-summary" aria-label="Verification outcomes">
      <div class="verification-outcome"><strong>Signature</strong>${badge(labels.signature)}</div>
      <div class="verification-outcome"><strong>Build provenance</strong>${badge(labels.provenance)}</div>
    </div>
    <section class="evidence-section"><h3>Checked file</h3>
      ${proof.digest?`<p class="checked-filename">${esc(proof.filename||'Unnamed file')}</p><dl class="evidence-facts"><dt>Size</dt><dd>${esc(proof.size)} bytes</dd><dt>Origin</dt><dd>${origin}</dd></dl><label>File SHA-256</label><pre class="evidence-hash">${esc(proof.digest)}</pre>`:'<p>No file checked yet.</p>'}
      <p class="evidence-note">${esc(proof.retrieval_status||'')}</p><p>${esc(proof.reason)}</p>
    </section>
    ${proof.container?'<p>Inside '+esc(proof.container.filename)+' → '+esc(proof.container.member)+'</p><p>Parent ZIP SHA-256</p><pre>'+esc(proof.container.digest)+'</pre>':''}
    ${attestationView(proof)}
    ${proof.searches?.length?table(['Repository searched','Location','Outcome'],proof.searches.map(s=>[esc(s.repository),esc(s.url||s.location||'Not recorded'),esc(s.status)+(s.reason?'<small>'+esc(s.reason)+'</small>':'')])):''}
    <section class="evidence-section"><h3>Conditions used for this check</h3>
    <dl class="evidence-facts"><dt>Expected source repository</dt><dd>${esc(proof.expected_repository||'Not specified')}</dd><dt>Expected source commit</dt><dd class="evidence-hash">${esc(proof.expected_commit||'Not specified')}</dd><dt>Expectation taken from</dt><dd>${esc(proof.expectation_basis||'Recorded package values or submitted check options')}</dd></dl>
    <p class="evidence-note">${esc(proof.policy||'No signer policy applied yet.')}</p></section>
    <section class="evidence-section"><h3>Check the package download</h3><p>Downloads the entire archive recorded for this package and checks evidence for its bytes.</p>${lookup}</section>
    ${zipMemberForm()}<h3>Check an uploaded file</h3><p>Select a ZIP, PHAR or another file. The whole selected file is checked.</p>${upload}
    <label>Sigstore bundle (optional)<input type="file" id="bundle"></label>
    <label class="checkline"><input type="checkbox" id="discover" checked>Find signed evidence for this uploaded file automatically</label>
    <p>Searches candidate GitHub repositories from package records. An explicit expected build repository also becomes a search location.</p>
    <details class="advanced-verification"><summary>Advanced verification settings</summary><p>Leave these empty to use the supported package-record and GitHub Actions defaults. Signer identity and issuer apply to the whole-file checks; ZIP member checks currently use the repository and commit fields. Supply values from publisher documentation or a reviewed project policy.</p>
    <label>Expected signer identity<input id="identity" placeholder="https://github.com/owner/repo/.github/workflows/release.yml@refs/tags/1.0.0"></label><small>Exact workflow identity. Confirm it from the publisher workflow and verification instructions.</small>
    <label>Expected issuer<input id="issuer" placeholder="https://token.actions.githubusercontent.com"></label><small>Identity provider. Supply both identity and issuer when overriding the signer.</small>
    <label>Expected build repository<input id="buildrepo" placeholder="owner/repository"></label>
    <label>Expected build commit<input id="buildcommit" placeholder="Full commit ID"></label></details>${btn('Verify uploaded file','proof',true)}`;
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
      zipSelection={...data,scan:report.id,package:detail};
    }else{
      if(!$('zipMember').value)return msg('Choose an eligible file.');
      msg('Checking selected file and searching for signed evidence…');
      report=await(await api(base+'/check',post({token:zipSelection.token,member:Number($('zipMember').value),build_repo:$('buildrepo')?.value||'',build_commit:$('buildcommit')?.value||''}))).json();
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
    report=await(await api('/api/evidence/'+report.id+'/'+detail,post({check:fileIndex}))).json();
    fileIndex=0;
    details();
  }catch(error){msg(error.message)}
});
// Retrieve the recorded archive and search GitHub for its attestation.
async function checkAutomatic(){const options={identity:($('identity')?.value||''),issuer:($('issuer')?.value||''),build_repo:($('buildrepo')?.value||''),build_commit:($('buildcommit')?.value||'')};msg('Retrieving archive and checking GitHub…');report=await(await api(`/api/proof-auto/${report.id}/${detail}`,post(options))).json();tab='Provenance';fileIndex=0;details()}

function exportPage(){page.innerHTML=title('Export report')+block(`<label>Report format<select id="format">${['json','md','pdf'].map(option)}</select></label><h3>Report preview</h3><p>${esc(report.title)} · ${report.items.length} packages</p>${table(['Package','Source','Download','File evidence'],report.items.slice(0,5).map(p=>[esc(p.name),badge(p.review.source),badge(p.review.download),badge(p.review.artifact)]))}<div class="actions">${btn('Generate report','download',true)}${btn('Cancel','results/'+report.id)}</div>`);$('format').value=cfg.format||'pdf'}

async function route(){const [view,id]=location.hash.slice(1).split('/');document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+(view||'home')));if(controller)controller.abort();try{if(!view||['home','history'].includes(view)){history=await(await api('/api/history')).json();if(view==='history'){page.innerHTML=title('Scan history')+block('<input id="query" placeholder="Search scans…" aria-label="Search scans"><div id="list"></div>');$('query').oninput=()=>{$('list').innerHTML=histories(history.filter(r=>r.title.toLowerCase().includes($('query').value.toLowerCase())))};$('query').oninput()}else home()}else if(view==='settings'){page.innerHTML=title('Settings')+block(tokenSettings())+block(`<h2>General</h2><label class="checkline"><input id="defaultDev" type="checkbox" ${cfg.dev===false?'':'checked'}>Include development packages by default</label><label>Default report format<select id="fmt">${['pdf','md','json'].map(option)}</select></label><p>File limit 5 MB · Request timeout 8 seconds · Review selected packages before public queries.</p><div class="actions">${btn('Save settings','save',true)}${btn('Clear public response cache','cache')}</div>`);$('fmt').value=cfg.format||'pdf'}else if(view==='review'&&draft.mode)reviewPage();else if(view==='results'&&id){report=await(await api('/api/report/'+encodeURIComponent(id))).json();results()}else form()}catch(e){page.textContent=e.message}}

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

document.addEventListener('click',async e=>{const a=e.target.closest('[data-act]')?.dataset.act;if(!a)return;try{if(a==='single'||a==='project'){mode=a;go('new')}else if(a==='review')await review();else if(a==='start')await run();else if(a==='cancel'){controller?.abort();go('new')}else if(a.startsWith('view:'))go('results/'+a.slice(5));else if(a.startsWith('file:')){fileIndex=0;detail=+a.slice(5);tab='Provenance';details()}else if(a.startsWith('detail:')){fileIndex=0;detail=+a.slice(7);tab='References';details()}else if(a.startsWith('tab:')){tab=a.slice(4);details()}else if(a==='export')exportPage();else if(a==='download')location.href=`/api/export/${report.id}/${$('format').value}`;else if(a==='proof')await checkProof();else if(a==='auto-proof')await checkAutomatic();else if(a==='save'){cfg={dev:$('defaultDev').checked,format:$('fmt').value};localStorage.setItem('composight-options',JSON.stringify(cfg));msg('Settings saved')}else if(a==='cache'){if(confirm('Clear cached public responses?')){await api('/api/cache/clear',post({}));msg('Cache cleared')}}else go(a)}catch(err){msg(err.message)}});window.onhashchange=route;route()})();

