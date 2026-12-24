// OMA-Sonic — 트랙에서 선택한 곡 상세 정보 패널 (오른쪽 Queue 위)
(function(){
  const qp=document.getElementById('queue-panel'); if(!qp) return;
  const box=document.createElement('div'); box.id='track-detail';
  box.innerHTML='<div class="td-head"><b>ⓘ 선택 곡 정보</b><span id="td-src"></span></div>'
    +'<div class="td-top"><img id="td-cover" alt=""><div class="td-title"><b id="td-title">곡을 선택하세요</b><small id="td-sub">트랙 목록에서 곡을 클릭하면 자세한 정보가 나와요</small></div></div>'
    +'<div id="td-rows"></div>';
  const anchor=document.getElementById('queue-panel-body'); // v38: Queue 상단(큰 사진·재생버튼·다음 5곡) 아래에 상세
  if(anchor) qp.insertBefore(box,anchor); else qp.appendChild(box);
  let curPath='';
  const fmtDur=s=>{ s=Math.round(+s||0); if(!s)return ''; const h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;
    return (h?h+':'+String(m).padStart(2,'0'):m)+':'+String(x).padStart(2,'0'); };
  const fmtSize=b=>{ b=+b||0; if(!b)return ''; if(b>=1048576)return (b/1048576).toFixed(1)+' MB';
    if(b>=1024)return Math.round(b/1024)+' KB'; return b+' B'; };
  function rows(t){
    const p=t.path||'';
    const ref=window.parseServerRef?window.parseServerRef(p):null;
    const serverName=ref?(ref.kind==='gonic'?'외부서버':'내부서버'):'서버';
    const orig=t.origPath||'';
    const list=[
      ['제목',t.title],['가수',t.artist],['앨범',t.album],['장르',t.genre],
      ['연도',t.year],['트랙번호',t.track_no],['길이',fmtDur(t.duration)],
      ['형식',(t.suffix||'').toUpperCase()],
      ['비트레이트',t.bitrate?t.bitrate+' kbps':''],
      ['파일 크기',fmtSize(t.size)],['ISRC',t.isrc],
      ['재생 횟수',(window.state&&state.playCounts&&state.playCounts[p])?state.playCounts[p]+'회':''],
      ['서버',serverName],
      ['폴더',orig.includes('/')?orig.split('/').slice(0,-1).join('/'):''],
      ['파일명',orig?orig.split('/').pop():'']
    ];
    return list.filter(r=>r[1]!==''&&r[1]!=null).map(r=>
      '<div class="td-row"><span>'+esc(r[0])+'</span><b title="'+esc(String(r[1]))+'">'+esc(String(r[1]))+'</b></div>').join('')
      ||'<div class="hint">정보가 없어요.</div>';
  }
  window.showTrackDetail=function(t){
    if(!t||!t.path) return;
    curPath=t.path;
    document.getElementById('td-title').textContent=t.title||'(제목 없음)';
    document.getElementById('td-sub').textContent=[t.artist,t.album].filter(Boolean).join(' · ');
    const ref0=window.parseServerRef?window.parseServerRef(t.path):null;
    document.getElementById('td-src').textContent=ref0&&ref0.kind==='gonic'?'외부서버':'내부서버';
    const img=document.getElementById('td-cover'); if(window.bindCover)window.bindCover(img,t.path);
    const el=document.getElementById('td-rows');
    el.innerHTML=rows(t);
  };
  // 재생 곡이 바뀌면 상세도 따라감 (선택만 한 곡은 클릭 때 표시)
  let lastPlay='';
  setInterval(()=>{ try{
    const t=(typeof curTrack==='function')?curTrack():null;
    if(t&&t.path&&t.path!==lastPlay){ lastPlay=t.path; window.showTrackDetail(t); }
  }catch(e){} },700);
})();
