"""Offline school lab. Replay metadata through the installed COMPOSIGHT engine."""
import asyncio, csv, json, sys, copy
from pathlib import Path
from collections import Counter
from itertools import combinations

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
import verification as v
from review import summarize

# Each condition changes exactly one field of a real package, or the availability of one source.
conditions = {
    'original':'agree', 'clone_spelling':'agree','commit_case':'agree',
    'source_commit':'difference','dist_commit':'difference','archive_selector':'difference',
    'archive_repository':'difference','source_repository':'difference',
    'github_timeout':'incomplete','github_tag_changed':'difference',
    'all_records_changed_together':'agree'
}

class Replay:
    def __init__(self, sample, condition):
        self.sample = sample
        self.condition = condition

    async def get(self,url):
        # Replay only the saved fields. Repository relationship responses are deliberately absent.
        if not url.startswith('https://repo.packagist.org/'):
            raise v.SourceError('Relationship outside replay scope.')
        s = self.sample
        return {'packages':{s['entry']['name']:[s['registry']]}},{'cache':'Offline replay'}

    async def github(self,repo,release):
        # Reuse resolved tag observations. No calls to public endpoints or execution of package code.
        tag = self.sample['tag']
        if repo != tag['repository'] or self.condition=='github_timeout':
            raise v.SourceError('The request timed out.')
        ref, commit = next(iter(tag['tag_commits'].items()))
        if self.condition in ('github_tag_changed','all_records_changed_together'):
            commit = other(commit)
        return v.observation('GitHub', raw=commit, tag=ref.split('/')[-1], cache='Offline replay')

def other(sha):
    return ('1' if sha[0]=='0' else '0') + sha[1:]

def change(p,condition):
    # The labels come from the scripted edits, independently of the scanner verdict.
    source,dist = p['source'],p['dist']
    sha = source['reference']
    if condition=='clone_spelling':
        source['url']='git@github.com:'+source['url'].split('github.com/')[1]
    elif condition=='commit_case':
        source['reference']=sha.upper()
    elif condition=='source_commit':
        source['reference']=other(sha)
    elif condition=='dist_commit':
        dist['reference']=other(sha)
    elif condition=='archive_selector':
        dist['url']=dist['url'].replace(sha,other(sha))
    elif condition=='archive_repository':
        dist['url']='https://api.github.com/repos/fixture-only/mirror/zipball/'+sha
    elif condition=='source_repository':
        source['url']='https://github.com/fixture-only/mirror.git'
    elif condition=='all_records_changed_together':
        source['reference']=dist['reference']=other(sha)
        dist['url']=dist['url'].replace(sha,other(sha))

async def run():
    samples=json.loads((ROOT/'observations.json').read_text())['observations']
    results=[]
    for case,expected in conditions.items():
        folder=ROOT/'controlled'/case
        folder.mkdir(parents=True,exist_ok=True)
        entries=[copy.deepcopy(s['entry']) for s in samples]
        for entry in entries:
            change(entry,case)
        # These are isolated input records, never installable project fixtures.
        lock=json.dumps({'packages':entries,'packages-dev':[]},indent=2)
        (folder/'composer.lock').write_text(lock,encoding='utf8')
        for i,(target,sample) in enumerate(zip(v.InputParser.parse(lock),samples,strict=True)):
            frozen=copy.deepcopy(sample)
            if case=='all_records_changed_together':
                change(frozen['registry'],case)
            item=await v.verify(target,Replay(frozen,case))
            summarize({'items':[item]})
            # Score only the stated task: any comparable source or distribution difference.
            flags=[f['check'] for f in item['review']['findings'] if f['status']=='Different']
            flags.extend(p['pair'] for p in item['pairs'] if p['outcome']=='Conflict')
            complete=all(e['commit'] for e in item['evidence']) and all(f['status']=='Match' for f in item['review']['findings'])
            observed='difference' if flags else 'agree' if complete else 'incomplete'
            label={'difference':{'difference':'TP','agree':'FN'},'agree':{'difference':'FP','agree':'TN'}}.get(expected,{}).get(observed,'unscored')
            results.append([case,i,target.name,target.version,sample['project'],expected,observed,label,' | '.join(flags),item['review']['needs_review']])
    with (ROOT/'results.csv').open('w',newline='',encoding='utf8') as out:
        writer=csv.writer(out)
        writer.writerow(['scenario','index','name','version','project','expected','actual','label','differences','needs_review'])
        writer.writerows(results)
    print(Counter(r[7] for r in results))
    print(Counter((r[0],r[6]) for r in results))
    assert all(r[5]==r[6] for r in results)

if __name__=='__main__':
    asyncio.run(run())
