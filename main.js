
const el=q=>document.querySelector(q)
const endpoint=window.JUQI_CLOUD||''
const explanation=el('#explain')
const secretEntry=el('#phrase')
const gateButton=el('#enter')
if(!endpoint){
  secretEntry.disabled=true
  explanation.textContent='共享服务尚未连接。'
}else{
  gateButton.disabled=false
  explanation.textContent=''
}
let ticket='',starting=false
// Nothing usable as a standalone bearer credential is written to browser storage.
const remember=el('#remember')
const deviceScope=location.pathname.replace(/index\.html$/,'')+'|'+endpoint
const encoder=new TextEncoder()
const deviceStorage=(mode,value)=>new Promise((resolve,reject)=>{
 const req=indexedDB.open('juqi-device-v1',1)
 req.onupgradeneeded=()=>req.result.createObjectStore('devices')
 req.onerror=()=>reject(Error('设备存储不可用'))
 req.onblocked=()=>reject(Error('设备存储不可用'))
 req.onsuccess=()=>{
  const db=req.result
  try{
   const tx=db.transaction('devices',mode==='read'?'readonly':'readwrite')
   const store=tx.objectStore('devices')
   const op=mode==='read'?store.get(deviceScope):mode==='remove'?store.delete(deviceScope):store.put(value,deviceScope)
   tx.oncomplete=()=>{db.close();resolve(op.result)}
   tx.onabort=()=>{db.close();reject(Error('设备登录保存失败'))}
  }catch(err){db.close();reject(err)}
 }
})
async function newDevice(){
 try{
  const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
  const encoded=await crypto.subtle.exportKey('spki',keys.publicKey)
  return {signer:keys.privateKey,publicKey:btoa(String.fromCharCode(...new Uint8Array(encoded)))}
 }catch{return null}
}
async function rememberDevice(snapshot,device){
 const certificate=snapshot.certificate
 delete snapshot.certificate
 if(!certificate||!device||device.signer.extractable||certificate.publicKey!==device.publicKey)return false
 try{await deviceStorage('write',{certificate,signer:device.signer});return true}catch{return false}
}
async function resume(device){
 const {challenge}=await call('/challenge')
 const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},device.signer,encoder.encode('juqi-login:'+challenge))
 const proof=btoa(String.fromCharCode(...new Uint8Array(signature)))
 const result=await call('/resume',{certificate:device.certificate,challenge,proof})
 await rememberDevice(result,{signer:device.signer,publicKey:device.certificate.publicKey})
 return result
}
async function forgetDevice(){
 await deviceStorage('remove').catch(()=>{})
}
let leaving=false
const exits=typeof BroadcastChannel==='function'?new BroadcastChannel('juqi-exit-'+deviceScope):null
if(exits)exits.onmessage=()=>{if(ticket){leaving=true;ticket='';location.reload()}}
async function signOut(){
 if(leaving)return
 leaving=true;ticket=''
 exits?.postMessage('end')
 await Promise.all([forgetDevice(),clearQueueData()])
 location.reload()
}
async function tryResume(){
 if(!endpoint){remember.disabled=true;return}
 gateButton.disabled=true
 try{
  const device=await deviceStorage('read')
  if(!device?.signer||device.signer.extractable||!device.certificate)return
  if(device.certificate.expires<Date.now()){await forgetDevice();return}
  if(!starting)await start('resume',device)
 }catch{
  remember.checked=false;remember.disabled=true
  explanation.textContent='此浏览器暂不支持记住设备，仍可用口令登录。'
 }finally{if(!starting)gateButton.disabled=false}
}

// Only fixed categories and timing data may enter the small, short-lived client outbox.
const outboxName='juqi-reports-v1:'+deviceScope
const dayMs=86400000,requestCap=60000,attemptCap=38000
const stagesAllowed=['github.check','github.read','github.write','github.photo','github.backup','cos.guard','cos.read','cos.write','cos.sign','request','client']
const typesAllowed=['network','timeout','busy','upstream','denied','format','conflict','storage','server']
const operationName=(path,body)=>path==='/update'?(body?.image?'upload':'save'):path.startsWith('/records')?(path.includes('history=')?'history':'sync'):path==='/media-index'?'album':path==='/media-links'?'links':path.startsWith('/photos/')?'photo':path.startsWith('/thumbs/')?'preview':'login'
const capError=()=>Object.assign(Error('网络响应较慢，请稍后重试'),{type:'timeout',stage:'client',retryable:true})
let pendingReports=[],sendingReports=false,retryNotice=null,reportAfter=0
function persistReports(){
 pendingReports=pendingReports.filter(x=>x.time>Date.now()-dayMs).slice(-12)
 try{
  if(pendingReports.length)localStorage.setItem(outboxName,JSON.stringify(pendingReports))
  else localStorage.removeItem(outboxName)
 }catch{}
}
try{
 const raw=JSON.parse(localStorage.getItem(outboxName)||'[]')
 if(Array.isArray(raw))pendingReports=raw.filter(x=>x&&Array.isArray(x.errors)&&x.time<=Date.now())
}catch{}
persistReports()
async function flushReports(){
 if(!ticket||leaving||sendingReports||!pendingReports.length||navigator.onLine===false||Date.now()<reportAfter)return
 sendingReports=true
 try{
  persistReports()
  for(const item of pendingReports.slice(0,3)){
   if(!ticket||leaving)break
   const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),4000)
   try{
    const r=await fetch(endpoint+'/diagnostics',{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',
     headers:{Authorization:'Bearer '+ticket,'Content-Type':'application/json'},body:JSON.stringify(item),signal:ctl.signal})
    if(!r.ok&&![400,404,413].includes(r.status)){reportAfter=Date.now()+60000;break}
    pendingReports=pendingReports.filter(x=>x.id!==item.id)
    persistReports()
   }catch{reportAfter=Date.now()+60000;break}finally{clearTimeout(timer)}
  }
 }finally{sendingReports=false}
}
window.addEventListener('online',flushReports)
function budget(){return {until:Date.now()+requestCap,retries:0}}
function waitForRetry(ms){return new Promise(resolve=>setTimeout(resolve,ms))}
async function call(path,body,photoProof,limit=budget()){
 const action=operationName(path,body),url=endpoint+path+(['/login','/resume','/update'].includes(path)?'?lite=1&covers=1':'')
 const readImage=action==='preview'||action==='photo',eligible=!readImage&&action!=='links'
 const id=crypto.randomUUID(),started=Date.now(),errors=[]
 const payload=body?JSON.stringify(body):undefined
 const signed=!!ticket
 let attempts=0,ok=false
 try{
  for(;;){
   if(leaving||signed&&!ticket)throw Error('请重新登录')
   const remaining=limit.until-Date.now()
   if(remaining<=0)throw capError()
   const entered=Date.now()
   attempts++
   const headers={'X-Juqi-Trace':id,'X-Juqi-Attempt':String(attempts)}
   if(ticket)headers.Authorization='Bearer '+ticket
   if(photoProof)headers['X-Photo-Proof']=photoProof
   if(body)headers['Content-Type']='application/json'
   const ctl=new AbortController()
   const timer=setTimeout(()=>ctl.abort(),Math.min(remaining,attemptCap))
   let problem,delay=0
   try{
    const r=await fetch(url,{headers,method:body?'POST':'GET',body:payload,credentials:'omit',cache:'no-store',redirect:'error',signal:ctl.signal})
    if(!r.ok){
     const detail=await r.json().catch(()=>({}))
     if(r.status===401){
      if(path==='/resume')await forgetDevice()
      if(ticket){ticket='';location.reload()}
     }
     const authMsg=r.status===401?(path==='/login'?'口令不正确':'设备登录已过期，请重新输入口令'):''
     const retryAfter=r.headers.get('Retry-After')
     const retryFloor=retryAfter?(Number.isFinite(Number(retryAfter))?1000*Number(retryAfter):Date.parse(retryAfter)-Date.now()):0
     const temporary=[408,429,500,502,503,504].includes(r.status)&&!(r.status===429&&action==='login')
     throw Object.assign(Error(authMsg||detail?.message||'服务暂时不可用，请稍后重试'),{
      status:r.status,type:typesAllowed.includes(detail?.type)?detail.type:'upstream',
      stage:stagesAllowed.includes(detail?.stage)?detail.stage:'request',
      upstream:Number.isInteger(detail?.upstream)?detail.upstream:0,
      retryable:temporary&&detail?.retryable!==false,retryFloor:retryFloor||0})
    }
    if(readImage){
     const bytes=new Uint8Array(await r.arrayBuffer())
     let raw=''
     for(let i=0;i<bytes.length;i+=16000)raw+=String.fromCharCode(...bytes.subarray(i,i+16000))
     ok=true
     return btoa(raw)
    }
    const data=await r.json()
    ok=true
    return data
   }catch(e){
    problem=e.status?e:ctl.signal.aborted?capError():Object.assign(Error('网络连接异常，请稍后重试'),{
     type:e instanceof SyntaxError?'format':'network',stage:'client',retryable:true})
    if(problem.status&&problem.status<500&&![408,429].includes(problem.status))throw problem
    errors.push({stage:problem.stage,type:problem.type,status:problem.status||0,upstream:problem.upstream||0,ms:Date.now()-entered})
    delay=Math.max(problem.retryFloor||0,limit.retries===0?2000:5000)
    if(!eligible||!problem.retryable||limit.retries>=2||Date.now()+delay+1200>=limit.until)throw problem
   }finally{clearTimeout(timer)}
   limit.retries++
   if(limit.retries===2&&retryNotice&&['save','upload'].includes(action))retryNotice()
   await waitForRetry(delay)
   if(document.hidden&&action==='upload')throw problem
  }
 }finally{
  if(errors.length&&!leaving){
   pendingReports.push({id,action,attempts,time:started,ms:Date.now()-started,outcome:ok?'recovered':'failed',errors})
   persistReports();void flushReports()
  }else if(ok&&pendingReports.length&&['login','sync','save','upload'].includes(action))void flushReports()
 }
}

// Isolated from device login. One transaction per prepared image, never entire batches or raw files.
const uploadDb='juqi-uploads-v1:'+deviceScope
function pendingTx(mode,job){
 return new Promise((resolve,reject)=>{
  let db,done=false,tx
  function end(value,error=false){
   if(done)return
   done=true;clearTimeout(timer);db?.close()
   if(error)reject(Error('本机暂存不可用'))
   else resolve(value)
  }
  const timer=setTimeout(()=>{try{tx?.abort()}catch{}end(null,true)},3000)
  try{
   const request=indexedDB.open(uploadDb,1)
   request.onupgradeneeded=()=>request.result.createObjectStore('drafts',{keyPath:'operation'})
   request.onerror=request.onblocked=()=>end(null,true)
   request.onsuccess=()=>{
    db=request.result
    if(done){db.close();return}
    try{
     tx=db.transaction('drafts',mode)
     const op=job(tx.objectStore('drafts'))
     tx.onabort=()=>end(null,true)
     tx.oncomplete=()=>end(op?.result)
    }catch{end(null,true)}
   }
  }catch{end(null,true)}
 })
}
async function readDraftList(){
 const items=[]
 await pendingTx('readwrite',store=>{
  const cursor=store.openCursor()
  cursor.onsuccess=()=>{
   const row=cursor.result
   if(!row)return
   const {id,hash,created,operation,startedRevision}=row.value
   if(!Number.isSafeInteger(created)||created<=Date.now()-dayMs||created>Date.now()+60000||
    !/^[a-zA-Z0-9_-]{1,60}$/.test(id)||!/^[a-f0-9]{64}$/.test(hash)||!/^[a-f0-9-]{36}$/.test(operation)||
    !Number.isSafeInteger(startedRevision))row.delete()
   else items.push({id,hash,created,operation,startedRevision})
   row.continue()
  }
 })
 return items.sort((a,b)=>a.created-b.created)
}
const initialDraftList=endpoint?readDraftList().catch(()=>[]):Promise.resolve([])
async function clearQueueData(){
 pendingReports=[];persistReports()
 await pendingTx('readwrite',s=>s.clear()).catch(()=>{})
}

async function start(mode,remembered=null){
 if(starting)return
 starting=true
 let input=secretEntry.value
 secretEntry.value=''
 gateButton.disabled=true
 try{
   explanation.textContent='正在核对口令…'
   const device=mode==='cloud'&&remember.checked?await newDevice():null
   const snap=mode==='resume'?await resume(remembered):await call('/login',{phrase:input,publicKey:device?.publicKey})
   input=''
    if(!snap.session||!Array.isArray(snap.members?.core))throw Error('登录失败')
    if(mode==='cloud'){
     if(remember.checked){if(!await rememberDevice(snap,device)){await forgetDevice();setTimeout(()=>toast('此浏览器未能记住设备，本次登录仍可用'),600)}}
     else await forgetDevice()
    }
    ticket=snap.session;delete snap.session;void flushReports()
    let deadline=Date.now()+snap.lifetime
    const end=()=>{ticket='';location.reload()}
    let refreshing=false
    const refreshSession=async()=>{
      if(!ticket||refreshing||leaving)return
      refreshing=true
      try{
       const existing=await deviceStorage('read')
       if(existing?.signer){
        const fresh=await resume(existing)
        if(!leaving){ticket=fresh.session;snap.photoProofs=fresh.photoProofs;deadline=Date.now()+fresh.lifetime}
       }
      }catch{}finally{
       refreshing=false
       if(!leaving){if(Date.now()>=deadline)end();else setTimeout(refreshSession,Math.max(60000,deadline-Date.now()-900000))}
      }
    }
    setTimeout(refreshSession,snap.lifetime-900000)
    window.addEventListener('pageshow',e=>{if(e.persisted||Date.now()>=deadline)end()})
    document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'&&Date.now()>=deadline)end()})
   explanation.textContent='正在加载记录…'
   const geo={local:{},abroad:{},centers:{},...{"cn":{"北京":true,"天津":true,"石家庄":true,"唐山":true,"秦皇岛":true,"邯郸":true,"邢台":true,"保定":true,"张家口":true,"承德":true,"沧州":true,"廊坊":true,"衡水":true,"太原":true,"大同":true,"阳泉":true,"长治":true,"晋城":true,"朔州":true,"晋中":true,"运城":true,"忻州":true,"临汾":true,"吕梁":true,"呼和浩特":true,"包头":true,"乌海":true,"赤峰":true,"通辽":true,"鄂尔多斯":true,"呼伦贝尔":true,"巴彦淖尔":true,"乌兰察布":true,"兴安盟":true,"锡林郭勒盟":true,"阿拉善盟":true,"沈阳":true,"大连":true,"鞍山":true,"抚顺":true,"本溪":true,"丹东":true,"锦州":true,"营口":true,"阜新":true,"辽阳":true,"盘锦":true,"铁岭":true,"朝阳":true,"葫芦岛":true,"长春":true,"吉林":true,"四平":true,"辽源":true,"通化":true,"白山":true,"松原":true,"白城":true,"延边朝鲜族自治州":true,"哈尔滨":true,"齐齐哈尔":true,"鸡西":true,"鹤岗":true,"双鸭山":true,"大庆":true,"伊春":true,"佳木斯":true,"七台河":true,"牡丹江":true,"黑河":true,"绥化":true,"大兴安岭":true,"上海":true,"南京":true,"无锡":true,"徐州":true,"常州":true,"苏州":true,"南通":true,"连云港":true,"淮安":true,"盐城":true,"扬州":true,"镇江":true,"泰州":true,"宿迁":true,"杭州":true,"宁波":true,"温州":true,"嘉兴":true,"湖州":true,"绍兴":true,"金华":true,"衢州":true,"舟山":true,"台州":true,"丽水":true,"合肥":true,"芜湖":true,"蚌埠":true,"淮南":true,"马鞍山":true,"淮北":true,"铜陵":true,"安庆":true,"黄山":true,"滁州":true,"阜阳":true,"宿州":true,"六安":true,"亳州":true,"池州":true,"宣城":true,"福州":true,"厦门":true,"莆田":true,"三明":true,"泉州":true,"漳州":true,"南平":true,"龙岩":true,"宁德":true,"南昌":true,"景德镇":true,"萍乡":true,"九江":true,"新余":true,"鹰潭":true,"赣州":true,"吉安":true,"宜春":true,"抚州":true,"上饶":true,"济南":true,"青岛":true,"淄博":true,"枣庄":true,"东营":true,"烟台":true,"潍坊":true,"济宁":true,"泰安":true,"威海":true,"日照":true,"临沂":true,"德州":true,"聊城":true,"滨州":true,"菏泽":true,"郑州":true,"开封":true,"洛阳":true,"平顶山":true,"安阳":true,"鹤壁":true,"新乡":true,"焦作":true,"濮阳":true,"许昌":true,"漯河":true,"三门峡":true,"南阳":true,"商丘":true,"信阳":true,"周口":true,"驻马店":true,"济源":true,"武汉":true,"黄石":true,"十堰":true,"宜昌":true,"襄阳":true,"鄂州":true,"荆门":true,"孝感":true,"荆州":true,"黄冈":true,"咸宁":true,"随州":true,"恩施土家族苗族自治州":true,"仙桃":true,"潜江":true,"天门":true,"神农架林":true,"长沙":true,"株洲":true,"湘潭":true,"衡阳":true,"邵阳":true,"岳阳":true,"常德":true,"张家界":true,"益阳":true,"郴州":true,"永州":true,"怀化":true,"娄底":true,"湘西土家族苗族自治州":true,"广州":true,"韶关":true,"深圳":true,"珠海":true,"汕头":true,"佛山":true,"江门":true,"湛江":true,"茂名":true,"肇庆":true,"惠州":true,"梅州":true,"汕尾":true,"河源":true,"阳江":true,"清远":true,"东莞":true,"中山":true,"潮州":true,"揭阳":true,"云浮":true,"南宁":true,"柳州":true,"桂林":true,"梧州":true,"北海":true,"防城港":true,"钦州":true,"贵港":true,"玉林":true,"百色":true,"贺州":true,"河池":true,"来宾":true,"崇左":true,"海口":true,"三亚":true,"三沙":true,"儋州":true,"五指山":true,"琼海":true,"文昌":true,"万宁":true,"东方":true,"定安":true,"屯昌":true,"澄迈":true,"临高":true,"白沙黎族自治":true,"昌江黎族自治":true,"乐东黎族自治":true,"陵水黎族自治":true,"保亭黎族苗族自治":true,"琼中黎族苗族自治":true,"重庆":true,"成都":true,"自贡":true,"攀枝花":true,"泸州":true,"德阳":true,"绵阳":true,"广元":true,"遂宁":true,"内江":true,"乐山":true,"南充":true,"眉山":true,"宜宾":true,"广安":true,"达州":true,"雅安":true,"巴中":true,"资阳":true,"阿坝藏族羌族自治州":true,"甘孜藏族自治州":true,"凉山彝族自治州":true,"贵阳":true,"六盘水":true,"遵义":true,"安顺":true,"毕节":true,"铜仁":true,"黔西南布依族苗族自治州":true,"黔东南苗族侗族自治州":true,"黔南布依族苗族自治州":true,"昆明":true,"曲靖":true,"玉溪":true,"保山":true,"昭通":true,"丽江":true,"普洱":true,"临沧":true,"楚雄彝族自治州":true,"红河哈尼族彝族自治州":true,"文山壮族苗族自治州":true,"西双版纳傣族自治州":true,"大理白族自治州":true,"德宏傣族景颇族自治州":true,"怒江傈僳族自治州":true,"迪庆藏族自治州":true,"拉萨":true,"日喀则":true,"昌都":true,"林芝":true,"山南":true,"那曲":true,"阿里":true,"西安":true,"铜川":true,"宝鸡":true,"咸阳":true,"渭南":true,"延安":true,"汉中":true,"榆林":true,"安康":true,"商洛":true,"兰州":true,"嘉峪关":true,"金昌":true,"白银":true,"天水":true,"武威":true,"张掖":true,"平凉":true,"酒泉":true,"庆阳":true,"定西":true,"陇南":true,"临夏回族自治州":true,"甘南藏族自治州":true,"西宁":true,"海东":true,"海北藏族自治州":true,"黄南藏族自治州":true,"海南藏族自治州":true,"果洛藏族自治州":true,"玉树藏族自治州":true,"海西蒙古族藏族自治州":true,"银川":true,"石嘴山":true,"吴忠":true,"固原":true,"中卫":true,"乌鲁木齐":true,"克拉玛依":true,"吐鲁番":true,"哈密":true,"昌吉回族自治州":true,"博尔塔拉蒙古自治州":true,"巴音郭楞蒙古自治州":true,"阿克苏":true,"克孜勒苏柯尔克孜自治州":true,"喀什":true,"和田":true,"伊犁哈萨克自治州":true,"塔城":true,"阿勒泰":true,"石河子":true,"阿拉尔":true,"图木舒克":true,"五家渠":true,"北屯":true,"铁门关":true,"双河":true,"可克达拉":true,"昆玉":true,"胡杨河":true,"台湾":true,"香港":true,"澳门":true,"_islands":true},"world":{"津巴布韦":true,"赞比亚":true,"也门":true,"越南":true,"委内瑞拉":true,"梵蒂冈":true,"瓦努阿图":true,"乌兹别克斯坦":true,"乌拉圭":true,"密克罗尼西亚":true,"马绍尔群岛":true,"北马里亚纳群岛":true,"美属维尔京群岛":true,"关岛":true,"美属萨摩亚":true,"波多黎各":true,"美国":true,"南乔治亚和南桑威奇群岛":true,"英属印度洋领地":true,"圣赫勒拿":true,"皮特凯恩群岛":true,"安圭拉":true,"福克兰群岛":true,"开曼群岛":true,"百慕大":true,"英属维尔京群岛":true,"特克斯和凯科斯群岛":true,"蒙特塞拉特":true,"泽西岛":true,"根西岛":true,"马恩岛":true,"英国":true,"阿联酋":true,"乌克兰":true,"乌干达":true,"土库曼斯坦":true,"土耳其":true,"突尼斯":true,"特立尼达和多巴哥":true,"汤加":true,"多哥":true,"东帝汶":true,"泰国":true,"坦桑尼亚":true,"塔吉克斯坦":true,"叙利亚":true,"瑞士":true,"瑞典":true,"斯威士兰":true,"苏里南":true,"南苏丹":true,"苏丹":true,"斯里兰卡":true,"西班牙":true,"韩国":true,"南非":true,"索马里":true,"Somaliland":true,"所罗门群岛":true,"斯洛伐克":true,"斯洛文尼亚":true,"新加坡":true,"塞拉利昂":true,"塞舌尔":true,"塞尔维亚":true,"塞内加尔":true,"沙特阿拉伯":true,"圣多美和普林西比":true,"圣马力诺":true,"萨摩亚":true,"圣文森特和格林纳丁斯":true,"圣卢西亚":true,"圣基茨和尼维斯":true,"卢旺达":true,"俄罗斯":true,"罗马尼亚":true,"卡塔尔":true,"葡萄牙":true,"波兰":true,"菲律宾":true,"秘鲁":true,"巴拉圭":true,"巴布亚新几内亚":true,"巴拿马":true,"帕劳":true,"巴基斯坦":true,"阿曼":true,"挪威":true,"朝鲜":true,"尼日利亚":true,"尼日尔":true,"尼加拉瓜":true,"新西兰":true,"纽埃":true,"库克群岛":true,"荷兰":true,"阿鲁巴":true,"库拉索":true,"尼泊尔":true,"瑙鲁":true,"纳米比亚":true,"莫桑比克":true,"摩洛哥":true,"西撒哈拉":true,"黑山":true,"蒙古":true,"摩尔多瓦":true,"摩纳哥":true,"墨西哥":true,"毛里求斯":true,"毛里塔尼亚":true,"马耳他":true,"马里":true,"马尔代夫":true,"马来西亚":true,"马拉维":true,"马达加斯加":true,"北马其顿":true,"卢森堡":true,"立陶宛":true,"列支敦士登":true,"利比亚":true,"利比里亚":true,"莱索托":true,"黎巴嫩":true,"拉脱维亚":true,"老挝":true,"吉尔吉斯斯坦":true,"科威特":true,"Kosovo":true,"基里巴斯":true,"肯尼亚":true,"哈萨克斯坦":true,"约旦":true,"日本":true,"牙买加":true,"意大利":true,"以色列":true,"巴勒斯坦领土":true,"爱尔兰":true,"伊拉克":true,"伊朗":true,"印度尼西亚":true,"印度":true,"冰岛":true,"匈牙利":true,"洪都拉斯":true,"海地":true,"圭亚那":true,"几内亚比绍":true,"几内亚":true,"危地马拉":true,"格林纳达":true,"希腊":true,"加纳":true,"德国":true,"格鲁吉亚":true,"冈比亚":true,"加蓬":true,"法国":true,"圣皮埃尔和密克隆群岛":true,"瓦利斯和富图纳":true,"法属圣马丁":true,"圣巴泰勒米":true,"法属波利尼西亚":true,"新喀里多尼亚":true,"法属南部领地":true,"奥兰群岛":true,"芬兰":true,"斐济":true,"埃塞俄比亚":true,"爱沙尼亚":true,"厄立特里亚":true,"赤道几内亚":true,"萨尔瓦多":true,"埃及":true,"厄瓜多尔":true,"多米尼加共和国":true,"多米尼克":true,"吉布提":true,"格陵兰":true,"法罗群岛":true,"丹麦":true,"捷克":true,"N. Cyprus":true,"塞浦路斯":true,"古巴":true,"克罗地亚":true,"科特迪瓦":true,"哥斯达黎加":true,"刚果（金）":true,"刚果（布）":true,"科摩罗":true,"哥伦比亚":true,"智利":true,"乍得":true,"中非共和国":true,"佛得角":true,"加拿大":true,"喀麦隆":true,"柬埔寨":true,"缅甸":true,"布隆迪":true,"布基纳法索":true,"保加利亚":true,"文莱":true,"巴西":true,"博茨瓦纳":true,"波斯尼亚和黑塞哥维那":true,"玻利维亚":true,"不丹":true,"贝宁":true,"伯利兹":true,"比利时":true,"白俄罗斯":true,"巴巴多斯":true,"孟加拉国":true,"巴林":true,"巴哈马":true,"阿塞拜疆":true,"奥地利":true,"澳大利亚":true,"Indian Ocean Ter.":true,"赫德岛和麦克唐纳群岛":true,"诺福克岛":true,"亚美尼亚":true,"阿根廷":true,"安提瓜和巴布达":true,"安哥拉":true,"安道尔":true,"阿尔及利亚":true,"阿尔巴尼亚":true,"阿富汗":true,"Siachen Glacier":true,"荷属圣马丁":true},"resources":{"map":"atlas.json?v=29b2e6a47133d1","places":"locations.json?v=5d3911829e955e"}}}
   
const readyGeo=new Set(),loads=new Map()
function ensureGeo(type){
 if(readyGeo.has(type))return Promise.resolve()
 if(!loads.has(type))loads.set(type,loadGeo(type).finally(()=>loads.delete(type)))
 return loads.get(type)
}
async function loadGeo(type){
 const path=geo.resources[type],url=new URL(path,location.href)
 const ctl=new AbortController()
 const timer=setTimeout(()=>ctl.abort(),35000)
 try{
  let cache
  try{cache=await caches.open('juqi-geo-'+location.pathname.replace(/index\.html$/,'').replace(/\//g,'-'))}catch{}
  const decode=async bytes=>{
   const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))
   const id=Array.from(digest.slice(0,7),n=>n.toString(16).padStart(2,'0')).join('')
   if(id!==url.searchParams.get('v'))throw Error('地理资源更新中，请稍后再试')
   return JSON.parse(new TextDecoder().decode(bytes))
  }
  let data
  if(cache)try{
   const stored=await cache.match(url)
   if(stored)data=await decode(await stored.arrayBuffer())
  }catch{}
  if(!data){
   const response=await fetch(url,{credentials:'omit',signal:ctl.signal,redirect:'error'})
   if(!response.ok)throw Error('地理资源暂时不可用')
   const bytes=await response.arrayBuffer()
   data=await decode(bytes)
   if(cache)void (async()=>{
    await cache.put(url,new Response(bytes,{headers:{'Content-Type':'application/json'}}))
    for(const key of await cache.keys())if(new URL(key.url).pathname===url.pathname&&key.url!==url.href)await cache.delete(key)
   })().catch(()=>{})
  }
  Object.assign(geo,data)
  readyGeo.add(type)
 }finally{clearTimeout(timer)}
}
let mapError=false,waitingForMap=false,pendingFocus=null
function loadMap(){
 if(waitingForMap)return
 waitingForMap=true
 ensureGeo('map').catch(()=>{mapError=true}).finally(()=>{
  waitingForMap=false
  if(page!=='map')return
  drawMap()
  if(!mapError&&pendingFocus){
   const [key,id]=pendingFocus
   pendingFocus=null
   if(get(id))focusArea(key,id)
  }
 })
}
function renderMap(rows){
 if(!rows.length)return empty()
 if(readyGeo.has('map'))return mapPage(rows)
 if(!mapError)loadMap()
 return `<div class="panel blank">${mapError?btn('retryMap','重新加载地图','secondary'):'正在加载地图…'}</div>`
}
function warmPlaces(){
 ensureGeo('places').then(()=>{if($('#otherCity'))hintPlaces()}).catch(()=>{})
}
function waitToParse(b){
 const original=$('#pasted')
 b.disabled=true
 ensureGeo('places').then(()=>{
  if(original===$('#pasted'))handle(b)
 }).catch(()=>{if(original===$('#pasted'))toast('地点词典加载失败，可重试或手动填写')})
 .finally(()=>{b.disabled=false})
}


   const directory=snap.members
   if(!Array.isArray(directory.core)||directory.core.length>8||directory.core.some(p=>typeof p!=='string'||!/^[\p{L}0-9_-]{1,30}$/u.test(p))||![directory.aliases,directory.partners].every(a=>a&&typeof a==='object'&&Object.values(a).every(t=>typeof t==='string')))throw Error('成员资料格式错误')
   let lastWrite=null
   const syncService={
     write:async(id,record)=>{
       const expected=snap.versions[id]||0
       const action=record===null?'delete':expected?(snap.records.some(r=>r.id===id)?'edit':'restore'):'add'
       const signature=JSON.stringify([id,action,expected,record])
       if(lastWrite?.signature!==signature)lastWrite={signature,operation:crypto.randomUUID()}
       const fresh=await call('/update',{operation:lastWrite.operation,id,action,record,expected})
       replaceState(fresh)
       lastWrite=null
     },
     // Only photo additions can be replayed safely. Keep one operation ID per file
     // and reuse the server record as-is. The SCF computes and appends its digest.
     appendPhoto:async(id,hash,picture,operation=crypto.randomUUID(),startedRevision=snap.revision)=>{
       const limit=budget()
       for(let attempt=0;attempt<4;attempt++){
         const record=snap.records.find(r=>r.id===id)
         if(!record)throw Object.assign(Error('这场聚会已被删除，已停止上传'),{removed:true})
         if(partialAlbum(record))await fillAlbum(id)
         if(record.photos.includes(hash))return
         if(record.photos.length>=60)throw Error('这场聚会已满 60 张，已停止上传')
         try{
           const result=await call('/update',{operation,id,action:'edit',expected:snap.versions[id],record,startedRevision,...picture},undefined,limit)
           replaceState(result)
           if(!snap.records.find(r=>r.id===id)?.photos.includes(hash))throw Object.assign(Error('照片已被移除，未再次添加'),{removed:true})
           return
         }catch(err){
           // A racing GitHub media creation can also report a not-yet-visible file.
           if(err.status!==409&&!(err.status===404&&err.message==='找不到照片'&&attempt===0))throw err
           if(attempt>0)await new Promise(resolve=>setTimeout(resolve,120*attempt+Math.random()*180))
           replaceState(await call('/records?lite=1',undefined,undefined,limit))
           const latest=snap.records.find(r=>r.id===id)
           if(!latest)throw Object.assign(Error('这场聚会已被删除，已停止上传'),{removed:true})
           if(latest.photos.includes(hash))return
           if(latest.photos.length>=60)throw Error('这场聚会已满 60 张，已停止上传')
         }
       }
       throw Error('同时上传的人较多，已同步最新照片，请重试剩余照片')
     },
     photo:(id,small)=>call((small?'/thumbs/':'/photos/')+id,undefined,snap.photoProofs?.[id])
   }
   function replaceState(fresh){
      if(fresh.revision<snap.revision)return
      const checked=readBundle({...fresh,format:'djql-1'})
      Object.assign(snap,fresh);all=checked.data;log=checked.changes;pruneImages(all);if(!workingPhoto)void reconcileDrafts()
   }
   let busy=false
   async function saveCloud(id,next){
     if(busy||workingPhoto)return
     busy=true
     toast('正在保存…')
     try{
      retryNotice=()=>toast('网络波动，正在重试')
      await syncService.write(id,next)
      close();resetFrame();redrawAtAnchor();toast('已同步')
     }catch(e){toast(e.message)}
     finally{busy=false;retryNotice=null}
   }
   const releases=[{"version":"v1.1","title":"照片墙与分享","date":"2026-12-17","items":["优化首页加载速度与浏览流畅度。","新增照片墙，支持按时间、人物、地点和活动筛选。","新增单场聚会分享，支持通过链接直达详情。","支持自动同步与下拉刷新。"]},{"version":"v1.0","title":"首次发布","date":"2026-12-17","items":["记录一次聚齐，点选人物、地点和 emoji，也可以直接粘贴一行记录。","按时间、人物、地点和活动筛选，点进统计数字就能回看对应的聚会。","在双人记录里自由选择人物，查看同场次数、最近同场日期和距今天数。","在地图上点亮去过的地方，在历史里翻看大事件和历届青苹果。","点开聚会详情就能贴照片。照片自动压缩，多人同时上传也能合并。"]}]

function releaseFooter(){
 return `<footer><button type="button" data-a="releaseNotes" aria-haspopup="dialog" title="更新公告">都聚齐了 · ${esc(releases[0].version)}</button></footer>`
}
function showReleaseNotes(fromMenu){
 const sections=releases.map(({version,title,date,items})=>
  `<section class="release">
   <h3><span>${esc(version)}</span>${esc(title)}<time datetime="${esc(date)}">${esc(date.replaceAll('-','.'))}</time></h3>
   <ul>${items.map(item=>`<li>${esc(item)}</li>`).join('')}</ul>
  </section>`).join('')
 modal('更新公告',sections,'',fromMenu)
}


const icons={"search":"<path d=\"m21 21-4.34-4.34\"/><circle cx=\"11\" cy=\"11\" r=\"8\"/>","ellipsis":"<circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/><circle cx=\"5\" cy=\"12\" r=\"1\"/>","chevron-down":"<path d=\"m6 9 6 6 6-6\"/>","chevron-right":"<path d=\"m9 18 6-6-6-6\"/>","chevron-left":"<path d=\"m15 18-6-6 6-6\"/>","plus":"<path d=\"M5 12h14\"/><path d=\"M12 5v14\"/>","x":"<path d=\"M18 6 6 18\"/><path d=\"m6 6 12 12\"/>","check":"<path d=\"M20 6 9 17l-5-5\"/>","calendar-days":"<path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M3 10h18\"/><path d=\"M8 14h.01\"/><path d=\"M12 14h.01\"/><path d=\"M16 14h.01\"/><path d=\"M8 18h.01\"/><path d=\"M12 18h.01\"/><path d=\"M16 18h.01\"/>","users-round":"<path d=\"M18 21a8 8 0 0 0-16 0\"/><circle cx=\"10\" cy=\"8\" r=\"5\"/><path d=\"M22 20c0-3.37-2-6.5-4-8a5 5 0 0 0-.45-8.3\"/>","map-pin":"<path d=\"M20 10c0 4.993-5.539 10.193-7.399 11.799a1 1 0 0 1-1.202 0C9.539 20.193 4 14.993 4 10a8 8 0 0 1 16 0\"/><circle cx=\"12\" cy=\"10\" r=\"3\"/>","tag":"<path d=\"M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z\"/><circle cx=\"7.5\" cy=\"7.5\" r=\".5\" fill=\"currentColor\"/>","list-filter":"<path d=\"M2 5h20\"/><path d=\"M6 12h12\"/><path d=\"M9 19h6\"/>","sliders-horizontal":"<path d=\"M10 5H3\"/><path d=\"M12 19H3\"/><path d=\"M14 3v4\"/><path d=\"M16 17v4\"/><path d=\"M21 12h-9\"/><path d=\"M21 19h-5\"/><path d=\"M21 5h-7\"/><path d=\"M8 10v4\"/><path d=\"M8 12H3\"/>","history":"<path d=\"M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8\"/><path d=\"M3 3v5h5\"/><path d=\"M12 7v5l4 2\"/>","chart-no-axes-column":"<path d=\"M5 21v-6\"/><path d=\"M12 21V3\"/><path d=\"M19 21V9\"/>","map":"<path d=\"M14.106 5.553a2 2 0 0 0 1.788 0l3.659-1.83A1 1 0 0 1 21 4.619v12.764a1 1 0 0 1-.553.894l-4.553 2.277a2 2 0 0 1-1.788 0l-4.212-2.106a2 2 0 0 0-1.788 0l-3.659 1.83A1 1 0 0 1 3 19.381V6.618a1 1 0 0 1 .553-.894l4.553-2.277a2 2 0 0 1 1.788 0z\"/><path d=\"M15 5.764v15\"/><path d=\"M9 3.236v15\"/>","book-open":"<path d=\"M12 7v14\"/><path d=\"M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z\"/>","circle-plus":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M8 12h8\"/><path d=\"M12 8v8\"/>","arrow-up-right":"<path d=\"M7 7h10v10\"/><path d=\"M7 17 17 7\"/>","download":"<path d=\"M12 15V3\"/><path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/><path d=\"m7 10 5 5 5-5\"/>","upload":"<path d=\"M12 3v12\"/><path d=\"m17 8-5-5-5 5\"/><path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/>","pencil":"<path d=\"M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z\"/><path d=\"m15 5 4 4\"/>","trash-2":"<path d=\"M10 11v6\"/><path d=\"M14 11v6\"/><path d=\"M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6\"/><path d=\"M3 6h18\"/><path d=\"M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2\"/>","rotate-ccw":"<path d=\"M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8\"/><path d=\"M3 3v5h5\"/>","play":"<path d=\"M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z\"/>","pause":"<rect x=\"14\" y=\"3\" width=\"5\" height=\"18\" rx=\"1\"/><rect x=\"5\" y=\"3\" width=\"5\" height=\"18\" rx=\"1\"/>","info":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 16v-4\"/><path d=\"M12 8h.01\"/>","arrow-down-up":"<path d=\"m3 16 4 4 4-4\"/><path d=\"M7 20V4\"/><path d=\"m21 8-4-4-4 4\"/><path d=\"M17 4v16\"/>","move-right":"<path d=\"M18 8L22 12L18 16\"/><path d=\"M2 12H22\"/>","clock-3":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 6v6h4\"/>","calendar-range":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M16 2v4\"/><path d=\"M3 10h18\"/><path d=\"M8 2v4\"/><path d=\"M17 14h-6\"/><path d=\"M13 18H7\"/><path d=\"M7 14h.01\"/><path d=\"M17 18h.01\"/>","list":"<path d=\"M3 5h.01\"/><path d=\"M3 12h.01\"/><path d=\"M3 19h.01\"/><path d=\"M8 5h13\"/><path d=\"M8 12h13\"/><path d=\"M8 19h13\"/>","clipboard":"<rect width=\"8\" height=\"4\" x=\"8\" y=\"2\" rx=\"1\" ry=\"1\"/><path d=\"M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2\"/>","copy":"<rect width=\"14\" height=\"14\" x=\"8\" y=\"8\" rx=\"2\" ry=\"2\"/><path d=\"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2\"/>","cloud-off":"<path d=\"M10.94 5.274A7 7 0 0 1 15.71 10h1.79a4.5 4.5 0 0 1 4.222 6.057\"/><path d=\"M18.796 18.81A4.5 4.5 0 0 1 17.5 19H9A7 7 0 0 1 5.79 5.78\"/><path d=\"m2 2 20 20\"/>","chart-column":"<path d=\"M3 3v16a2 2 0 0 0 2 2h16\"/><path d=\"M18 17V9\"/><path d=\"M13 17V5\"/><path d=\"M8 17v-3\"/>","table-2":"<path d=\"M9 3H5a2 2 0 0 0-2 2v4m6-6h10a2 2 0 0 1 2 2v4M9 3v18m0 0h10a2 2 0 0 0 2-2V9M9 21H5a2 2 0 0 1-2-2V9m0 0h18\"/>","calendar":"<path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M3 10h18\"/>","check-check":"<path d=\"M18 6 7 17l-5-5\"/><path d=\"m22 10-7.5 7.5L13 16\"/>","user-round":"<circle cx=\"12\" cy=\"8\" r=\"5\"/><path d=\"M20 21a8 8 0 0 0-16 0\"/>","list-todo":"<path d=\"M13 5h8\"/><path d=\"M13 12h8\"/><path d=\"M13 19h8\"/><path d=\"m3 17 2 2 4-4\"/><rect x=\"3\" y=\"4\" width=\"6\" height=\"6\" rx=\"1\"/>","file-text":"<path d=\"M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z\"/><path d=\"M14 2v5a1 1 0 0 0 1 1h5\"/><path d=\"M10 9H8\"/><path d=\"M16 13H8\"/><path d=\"M16 17H8\"/>","undo-2":"<path d=\"M9 14 4 9l5-5\"/><path d=\"M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5a5.5 5.5 0 0 1-5.5 5.5H11\"/>","list-ordered":"<path d=\"M11 5h10\"/><path d=\"M11 12h10\"/><path d=\"M11 19h10\"/><path d=\"M4 4h1v5\"/><path d=\"M4 9h2\"/><path d=\"M6.5 20H3.4c0-1 2.6-1.925 2.6-3.5a1.5 1.5 0 0 0-2.6-1.02\"/>","arrow-up":"<path d=\"m5 12 7-7 7 7\"/><path d=\"M12 19V5\"/>","arrow-left":"<path d=\"m12 19-7-7 7-7\"/><path d=\"M19 12H5\"/>","settings-2":"<path d=\"M14 17H5\"/><path d=\"M19 7h-9\"/><circle cx=\"17\" cy=\"17\" r=\"3\"/><circle cx=\"7\" cy=\"7\" r=\"3\"/>","route":"<circle cx=\"6\" cy=\"19\" r=\"3\"/><path d=\"M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15\"/><circle cx=\"18\" cy=\"5\" r=\"3\"/>","clipboard-paste":"<path d=\"M11 14h10\"/><path d=\"M16 4h2a2 2 0 0 1 2 2v1.344\"/><path d=\"m17 18 4-4-4-4\"/><path d=\"M8 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 1.793-1.113\"/><rect x=\"8\" y=\"2\" width=\"8\" height=\"4\" rx=\"1\"/>","calendar-check":"<path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M3 10h18\"/><path d=\"m9 16 2 2 4-4\"/>","send":"<path d=\"M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z\"/><path d=\"m21.854 2.147-10.94 10.939\"/>","refresh-cw":"<path d=\"M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8\"/><path d=\"M21 3v5h-5\"/><path d=\"M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16\"/><path d=\"M8 16H3v5\"/>","image":"<rect x=\"3\" y=\"3\" width=\"18\" height=\"18\" rx=\"3\"/><circle cx=\"8\" cy=\"8\" r=\"2\"/><path d=\"m21 15-5-5L5 21\"/>","share":"<path d=\"M12 3v12m-5-7 5-5 5 5M6 11H4v10h16V11h-2\"/>"}
const catalog=[
 {
  "name": "佳木斯",
  "country": "中国",
  "xy": [
   130.32,
   46.8
  ]
 },
 {
  "name": "桦川",
  "country": "中国",
  "xy": [
   130.72,
   47.02
  ]
 },
 {
  "name": "哈尔滨",
  "country": "中国",
  "xy": [
   126.64,
   45.76
  ]
 },
 {
  "name": "沈阳",
  "country": "中国",
  "xy": [
   123.43,
   41.8
  ]
 },
 {
  "name": "北京",
  "country": "中国",
  "xy": [
   116.4,
   39.9
  ],
  "alias": [
   "Beijing"
  ]
 },
 {
  "name": "杭州",
  "country": "中国",
  "xy": [
   120.16,
   30.27
  ],
  "alias": [
   "Hangzhou"
  ]
 },
 {
  "name": "上海",
  "country": "中国",
  "xy": [
   121.47,
   31.23
  ]
 },
 {
  "name": "广州",
  "country": "中国",
  "xy": [
   113.26,
   23.13
  ]
 },
 {
  "name": "深圳",
  "country": "中国",
  "xy": [
   114.06,
   22.55
  ]
 },
 {
  "name": "香港",
  "country": "中国",
  "xy": [
   114.17,
   22.3
  ],
  "alias": [
   "HK",
   "Hong Kong"
  ]
 },
 {
  "name": "南沙",
  "country": "中国",
  "xy": [
   113.53,
   22.8
  ]
 },
 {
  "name": "澳大利亚",
  "country": "澳大利亚",
  "xy": [
   134,
   -25.6
  ],
  "alias": [
   "Australia"
  ]
 },
 {
  "name": "成都",
  "country": "中国",
  "xy": [
   104.07,
   30.67
  ]
 },
 {
  "name": "天津",
  "country": "中国",
  "xy": [
   117.2,
   39.13
  ]
 },
 {
  "name": "武汉",
  "country": "中国",
  "xy": [
   114.3,
   30.6
  ]
 },
 {
  "name": "南京",
  "country": "中国",
  "xy": [
   118.8,
   32.06
  ]
 },
 {
  "name": "重庆",
  "country": "中国",
  "xy": [
   106.55,
   29.56
  ]
 },
 {
  "name": "长沙",
  "country": "中国",
  "xy": [
   112.94,
   28.23
  ]
 },
 {
  "name": "大连",
  "country": "中国",
  "xy": [
   121.61,
   38.91
  ]
 },
 {
  "name": "三亚",
  "country": "中国",
  "xy": [
   109.51,
   18.25
  ]
 },
 {
  "name": "澳门",
  "country": "中国",
  "xy": [
   113.55,
   22.2
  ],
  "alias": [
   "Macao"
  ]
 },
 {
  "name": "日本",
  "country": "日本",
  "xy": [
   138,
   36
  ],
  "alias": [
   "Japan"
  ]
 },
 {
  "name": "韩国",
  "country": "韩国",
  "xy": [
   127.9,
   36.4
  ]
 },
 {
  "name": "马来西亚",
  "country": "马来西亚",
  "xy": [
   102,
   4.2
  ]
 },
 {
  "name": "印度尼西亚",
  "country": "印度尼西亚",
  "xy": [
   118,
   -4
  ]
 },
 {
  "name": "越南",
  "country": "越南",
  "xy": [
   106,
   16
  ]
 },
 {
  "name": "菲律宾",
  "country": "中国",
  "xy": [
   122,
   12
  ]
 },
 {
  "name": "西安",
  "country": "中国",
  "xy": [
   108.94,
   34.34
  ]
 },
 {
  "name": "青岛",
  "country": "中国",
  "xy": [
   120.38,
   36.07
  ]
 },
 {
  "name": "苏州",
  "country": "中国",
  "xy": [
   120.6,
   31.3
  ]
 },
 {
  "name": "厦门",
  "country": "中国",
  "xy": [
   118.09,
   24.48
  ]
 },
 {
  "name": "长春",
  "country": "中国",
  "xy": [
   125.3,
   43.82
  ]
 },
 {
  "name": "珠海",
  "country": "中国",
  "xy": [
   113.58,
   22.27
  ]
 },
 {
  "name": "新加坡",
  "country": "新加坡",
  "xy": [
   103.8,
   1.3
  ]
 },
 {
  "name": "济南",
  "country": "中国",
  "xy": [
   117,
   36.65
  ]
 },
 {
  "name": "郑州",
  "country": "中国",
  "xy": [
   113.63,
   34.75
  ]
 },
 {
  "name": "昆明",
  "country": "中国",
  "xy": [
   102.71,
   25.04
  ]
 },
 {
  "name": "法国",
  "country": "法国",
  "xy": [
   2.2,
   46.2
  ]
 },
 {
  "name": "英国",
  "country": "英国",
  "xy": [
   -2,
   54
  ]
 },
 {
  "name": "加拿大",
  "country": "加拿大",
  "xy": [
   -107,
   56
  ]
 },
 {
  "name": "美国",
  "country": "美国",
  "xy": [
   -100,
   39
  ],
  "alias": [
   "USA"
  ]
 },
 {
  "name": "德国",
  "country": "德国",
  "xy": [
   10,
   51
  ]
 },
 {
  "name": "新西兰",
  "country": "新西兰",
  "xy": [
   172,
   -41
  ]
 },
 {
  "name": "泰国",
  "country": "泰国",
  "xy": [
   101,
   15
  ],
  "alias": [
   "Thailand"
  ]
 },
 {
  "name": "大湾区",
  "country": "中国",
  "xy": [
   113.2,
   22.6
  ]
 },
 {
  "name": "意大利",
  "country": "意大利",
  "xy": [
   12,
   42
  ]
 },
 {
  "name": "瑞士",
  "country": "瑞士",
  "xy": [
   8,
   47
  ]
 },
 {
  "name": "俄罗斯",
  "country": "俄罗斯",
  "xy": [
   97,
   62
  ]
 },
 {
  "name": "西班牙",
  "country": "西班牙",
  "xy": [
   -4,
   40
  ]
 },
 {
  "name": "印度",
  "country": "印度",
  "xy": [
   78,
   21
  ]
 },
 {
  "name": "土耳其",
  "country": "土耳其",
  "xy": [
   35,
   39
  ]
 },
 {
  "name": "冰岛",
  "country": "冰岛",
  "xy": [
   -19,
   65
  ]
 },
 {
  "name": "荷兰",
  "country": "荷兰",
  "xy": [
   5.5,
   52
  ]
 },
 {
  "name": "埃及",
  "country": "埃及",
  "xy": [
   30,
   27
  ]
 },
 {
  "name": "阿联酋",
  "country": "阿联酋",
  "xy": [
   54,
   24
  ]
 },
 {
  "name": "葡萄牙",
  "country": "葡萄牙",
  "xy": [
   -8,
   39
  ]
 },
 {
  "name": "巴西",
  "country": "巴西",
  "xy": [
   -53,
   -10
  ]
 },
 {
  "name": "墨西哥",
  "country": "墨西哥",
  "xy": [
   -102,
   23
  ]
 },
 {
  "name": "南非",
  "country": "南非",
  "xy": [
   25,
   -29
  ]
 },
 {
  "name": "阿根廷",
  "country": "阿根廷",
  "xy": [
   -64,
   -34
  ]
 },
 {
  "name": "爱尔兰",
  "country": "爱尔兰",
  "xy": [
   -8,
   53
  ]
 },
 {
  "name": "希腊",
  "country": "希腊",
  "xy": [
   22,
   39
  ]
 },
 {
  "name": "挪威",
  "country": "挪威",
  "xy": [
   9,
   62
  ]
 },
 {
  "name": "瑞典",
  "country": "瑞典",
  "xy": [
   17,
   62
  ]
 },
 {
  "name": "芬兰",
  "country": "芬兰",
  "xy": [
   26,
   64
  ]
 },
 {
  "name": "丹麦",
  "country": "丹麦",
  "xy": [
   10,
   56
  ]
 },
 {
  "name": "捷克",
  "country": "捷克",
  "xy": [
   15.4,
   49.8
  ]
 },
 {
  "name": "奥地利",
  "country": "奥地利",
  "xy": [
   14,
   47
  ]
 },
 {
  "name": "比利时",
  "country": "比利时",
  "xy": [
   4.6,
   50.7
  ]
 },
 {
  "name": "马尔代夫",
  "country": "马尔代夫",
  "xy": [
   73,
   4
  ]
 },
 {
  "name": "悉尼",
  "country": "澳大利亚",
  "alias": [
   "Sydney"
  ]
 },
 {
  "name": "墨尔本",
  "country": "澳大利亚",
  "alias": [
   "Melbourne"
  ]
 },
 {
  "name": "布里斯班",
  "country": "澳大利亚",
  "alias": [
   "Brisbane"
  ]
 },
 {
  "name": "澳洲",
  "country": "澳大利亚"
 },
 {
  "name": "曼谷",
  "country": "泰国",
  "alias": [
   "Bangkok"
  ]
 },
 {
  "name": "芭提雅",
  "country": "泰国"
 },
 {
  "name": "清迈",
  "country": "泰国",
  "alias": [
   "Chiang Mai"
  ]
 },
 {
  "name": "普吉岛",
  "country": "泰国",
  "alias": [
   "Phuket"
  ],
  "xy": [
   98.35,
   7.95
  ]
 },
 {
  "name": "东京",
  "country": "日本",
  "alias": [
   "Tokyo"
  ]
 },
 {
  "name": "京都",
  "country": "日本",
  "alias": [
   "Kyoto"
  ]
 },
 {
  "name": "大阪",
  "country": "日本",
  "alias": [
   "Osaka"
  ]
 },
 {
  "name": "札幌",
  "country": "日本",
  "alias": [
   "Sapporo"
  ]
 },
 {
  "name": "首尔",
  "country": "韩国",
  "alias": [
   "Seoul"
  ]
 },
 {
  "name": "釜山",
  "country": "韩国"
 },
 {
  "name": "巴黎",
  "country": "法国",
  "alias": [
   "Paris"
  ]
 },
 {
  "name": "柏林",
  "country": "德国",
  "alias": [
   "Berlin"
  ]
 },
 {
  "name": "伦敦",
  "country": "英国",
  "alias": [
   "London"
  ]
 },
 {
  "name": "纽约",
  "country": "美国",
  "alias": [
   "New York City",
   "New York"
  ]
 },
 {
  "name": "洛杉矶",
  "country": "美国",
  "alias": [
   "Los Angeles"
  ]
 },
 {
  "name": "旧金山",
  "country": "美国",
  "alias": [
   "San Francisco"
  ]
 },
 {
  "name": "波士顿",
  "country": "美国"
 },
 {
  "name": "温哥华",
  "country": "加拿大",
  "alias": [
   "Vancouver"
  ]
 },
 {
  "name": "多伦多",
  "country": "加拿大",
  "alias": [
   "Toronto"
  ]
 },
 {
  "name": "胡志明市",
  "country": "越南"
 },
 {
  "name": "巴厘岛",
  "country": "印度尼西亚"
 },
 {
  "name": "吉隆坡",
  "country": "马来西亚"
 },
 {
  "name": "奥克兰",
  "country": "新西兰",
  "alias": [
   "Auckland"
  ]
 },
 {
  "name": "罗马",
  "country": "意大利",
  "alias": [
   "Rome"
  ]
 },
 {
  "name": "迪拜",
  "country": "阿联酋"
 },
 {
  "name": "慕尼黑",
  "country": "德国"
 },
 {
  "name": "苏黎世",
  "country": "瑞士"
 },
 {
  "name": "马德里",
  "country": "西班牙"
 },
 {
  "name": "波尔图",
  "country": "葡萄牙"
 },
 {
  "name": "里斯本",
  "country": "葡萄牙"
 },
 {
  "name": "米兰",
  "country": "意大利"
 },
 {
  "name": "布拉格",
  "country": "捷克"
 },
 {
  "name": "维也纳",
  "country": "奥地利"
 },
 {
  "name": "美东",
  "country": "美国"
 },
 {
  "name": "西雅图",
  "country": "美国",
  "alias": [
   "Seattle"
  ]
 },
 {
  "name": "芝加哥",
  "country": "美国"
 },
 {
  "name": "华盛顿",
  "country": "美国",
  "alias": [
   "Washington"
  ]
 },
 {
  "name": "圣地亚哥",
  "country": "美国"
 },
 {
  "name": "名古屋",
  "country": "日本"
 },
 {
  "name": "冲绳",
  "country": "日本"
 },
 {
  "name": "福冈",
  "country": "日本"
 },
 {
  "name": "普吉",
  "country": "泰国",
  "alias": [
   "Phuket"
  ],
  "xy": [
   98.35,
   7.95
  ]
 },
 {
  "name": "岘港",
  "country": "越南"
 },
 {
  "name": "台北",
  "country": "中国",
  "xy": [
   121.52,
   25.03
  ],
  "alias": [
   "Taipei"
  ]
 },
 {
  "name": "高雄",
  "country": "中国",
  "xy": [
   120.31,
   22.62
  ]
 },
 {
  "name": "台中",
  "country": "中国",
  "xy": [
   120.67,
   24.16
  ]
 }
]


const memberDirectory=directory
const core=directory.core
function canonicalPerson(name){
 let current=name.trim().toLowerCase()
 const seen=new Set()
 while(Object.hasOwn(directory.aliases,current)&&!seen.has(current)){
  seen.add(current)
  current=directory.aliases[current].toLowerCase()
 }
 return current
}
const renamePeople=s=>s.replace(/[a-z]+/gi,v=>Object.hasOwn(directory.aliases,v.toLowerCase())?canonicalPerson(v):v)
const householdDigits={'一':1,'二':2,'两':2,'三':3,'四':4,'五':5,'六':6,'七':7,'八':8,'九':9,'十':10}
const familyPattern=/([一二两三四五六七八九十]|\d{1,2})家(?:[一二两三四五六七八九十\d]+人)?/u
function familyMembers(source,missing=[]){
 const text=renamePeople(source)
 const tokens=text.match(/[a-z]{2,10}|(?:[一二两三四五六七八九十]|\d{1,2})家(?:[一二两三四五六七八九十\d]+人)?/gi)||[]
 const people=[],descriptions=[]
 let recent=[],incomplete=false
 for(const token of tokens){
  const m=token.match(familyPattern)
  if(!m){const p=canonicalPerson(token);people.push(p);recent.push(p);continue}
  const n=householdDigits[m[1]]||Number(m[1])
  const named=recent.slice(-n)
  const desc=n===1&&named.length?named[0]+token:token
  descriptions.push(desc)
  if(!n||named.length!==n)incomplete=true
  for(const p of named){
   const partner=Object.hasOwn(directory.partners,p)?canonicalPerson(directory.partners[p]):null
   if(partner)people.push(partner)
   else incomplete=true
  }
  recent=[]
 }
 return {people:uniq(people).filter(p=>!missing.includes(p)).sort(order),description:uniq(descriptions).join('、'),incomplete}
}
function familyNote(note,description){
 return !description||note.includes(description)?note:[note,description].filter(Boolean).join(' · ')
}



const regionOf=p=>p.region||p.name
const searchNames=p=>[p.name,...(p.alias||[])]
const index=new Map(catalog.flatMap(p=>searchNames(p).map(n=>[n.toLowerCase(),p])))
const lookup=(obj,s)=>Object.hasOwn(obj,s)?obj[s]:''
function locate(place){
 const name=place.trim(),k=name.toLowerCase()
 const p=index.get(k),city=p?.name||name
 const domestic=lookup(geo.local,city)||lookup(geo.local,city.replace(/市$/,''))
 const foreign=(p&&p.country!=='中国'?p.country:'')||lookup(geo.abroad,k)||lookup(geo.abroad,k.replace(/市$/,''))||lookup(geo.abroad,city.toLowerCase())
 return {name,region:domestic||foreign||city}
}
function pointName(p){
 const key=p.name.toLowerCase(),canon=index.get(key)?.name||p.name
 return canon.endsWith('市')&&canon.slice(0,-1)===p.region?p.region:canon
}
function mapped(k){return !!(lookup(geo.cn,k)||lookup(geo.world,k))}
function pin(p){
 const key=pointName(p)
 if(!mapped(p.region)||lookup(geo.world,p.region)&&key===p.region)return null
 const manual=index.get(key.toLowerCase())
 if(manual?.xy)return manual.xy
 if(lookup(geo.world,p.region)){
   for(const n of [...(manual?.alias||[]),key,key.replace(/市$/,'')]){
     const k=n.toLowerCase()
     if((!readyGeo.has("places")||lookup(geo.abroad,k)===p.region)&&lookup(geo.centers,k))return geo.centers[k]
   }
   return null
 }
 return lookup(geo.centers,key)||lookup(geo.centers,key.replace(/(县|区|市)$/,''))||(p.region.startsWith(key)&&p.region.endsWith('自治州')&&lookup(geo.centers,p.region))||null
}
function locationList(s){
 return uniq(s.split(/[，,、+／/；;\n]+/).map(t=>t.trim()).flatMap(t=>lookup(geo.abroad,t.toLowerCase())||index.has(t.toLowerCase())?[t]:t.split(/\s+/))).map(locate)
}
function extractLocations(text,known=[]){
 let s=text.replace(/(?:[一二两三四五六七八九十]|\d{1,2})家(?:[一二两三四五六七八九十\d]+人)?/gu,' ').replace(/[和与在]/g,' ')
 let locations=[],rest=s
 const knownNames=uniq([...index.keys(),...known.map(p=>p.name||p),...Object.keys(geo.local)]).sort((a,b)=>b.length-a.length)
 for(const word of knownNames){
  const i=rest.toLowerCase().indexOf(word.toLowerCase())
  if(i<0)continue
  locations.push({i:text.toLowerCase().indexOf(word.toLowerCase()),word:rest.slice(i,i+word.length)})
  rest=rest.slice(0,i)+' '.repeat(word.length)+rest.slice(i+word.length)
 }
 for(const [name] of rest.matchAll(/[\u3400-\u9fff]{2,}|[A-Z][a-z]{2,}(?: [A-Z][a-z]+)*|[a-zA-Z]{3,}/g)){
  if(core.includes(name.toLowerCase())||/^(昨天|今天|打球|喝酒|唱歌|篮球|婚礼|麻将|烧烤|青苹果)/.test(name))continue
  if(lookup(geo.abroad,name.toLowerCase())||/^[\u3400-\u9fff]+$/.test(name)){
   locations.push({i:text.indexOf(name),word:name});rest=rest.replace(name,' ')
  }
 }
 return {locations:uniq(locations.sort((a,b)=>a.i-b.i).map(x=>x.word)).map(locate),rest}
}
const uniq=a=>[...new Set(a.filter(Boolean))]
const split=s=>uniq(s.trim().split(/[\s,，、+／/]+/))
const ordinal=p=>core.includes(p)?core.indexOf(p):core.length
const order=(a,b)=>ordinal(a)-ordinal(b)||a.localeCompare(b,'zh')
const pad=n=>('0'+n).slice(-2)
const iso=d=>new Date(d).toISOString().slice(0,10)
const today=()=>iso(Date.now()+28800000)
const delta=(a,b)=>(Date.parse(b)-Date.parse(a))/86400000
const plus=(d,n)=>iso(Date.parse(d)+86400000*n)
const valid=d=>typeof d==='string'&&/^(19|20)\d\d-\d\d-\d\d$/.test(d)&&!isNaN(Date.parse(d))&&iso(d)===d
function dates(a,b){return Array.from({length:delta(a,b)+1},(_,i)=>plus(a,i))}
const newest=(a,b)=>b.start.localeCompare(a.start)||b.id.localeCompare(a.id)

// Match whole sequences, including flags, keycaps, skin tones and ZWJ sequences.
// Keep the existing selector-insensitive keys so historical filters keep working.
const emojiPattern=/(?:\p{Regional_Indicator}{2}|[0-9#*]\uFE0F?\u20E3|\p{Extended_Pictographic}[\uFE0E\uFE0F]?\p{Emoji_Modifier}?(?:[\u{E0020}-\u{E007E}]+\u{E007F})?(?:\u200D\p{Extended_Pictographic}[\uFE0E\uFE0F]?\p{Emoji_Modifier}?)*)/gu
function emojiKey(s){return s.replace(/[\uFE0E\uFE0F]/g,'')}
function emojis(text){return uniq((String(text).match(emojiPattern)||[]).map(emojiKey))}
function withoutEmoji(text){return text.replace(emojiPattern,'').replace(/[\uFE0E\uFE0F\u200D]/g,'').trim()}
function activityValues(tags,note=''){
 return uniq([...tags.flatMap(t=>emojis(t)),...emojis(note)])
}
// A numbered edition is a special case of a manually selected major event.
const editionPattern=/青苹果\s*(\d+\.\d+)(?!\d|\.\d)/u
function editionText(note){return note.match(editionPattern)?.[1]||''}
function isMajor(r){return r.kind==='story'||r.kind==='apple'}
function gatheringKind(major,note){
 if(!major)return 'meet'
 return editionText(note)?'apple':'story'
}
function keepHeadcount(note,source){
 const mentions=uniq(source.match(/\d+\s*人\s*聚齐/gu)||[])
 for(const phrase of mentions){
  if(!note.replace(/\s/g,'').includes(phrase.replace(/\s/g,'')))note=[note,phrase].filter(Boolean).join(' · ')
 }
 return note
}
function normalizeEntry(input){
 const r={...input}
 if(r.extra==='部分名单待补'||r.extra?.endsWith('推算'))r.extra=''
 if(r.count&&r.count!==r.people?.length&&!/\d+\s*人\s*聚齐|\d+\s*\/\s*\d+/.test(r.note)){
  r.note=keepHeadcount(r.note,r.count+'人聚齐')
 }
 if(r.people?.length)r.count=null
 if(!Array.isArray(r.tags)||r.tags.some(t=>typeof t!=='string'))throw Error('请检查活动')
 // Keep text from older tags only as a note, never in the activity column.
 const words=uniq(r.tags.map(withoutEmoji)).filter(w=>!r.note.includes(w))
 if(words.length)r.note=[r.note,...words].filter(Boolean).join(' · ')
 r.tags=activityValues(r.tags,r.note)
 // Stored apple/story records already belong to history. Never promote a normal
 // record based on its tags, pasted source, or note when reloading the list.
 if(isMajor(r))r.kind=gatheringKind(true,r.note)
 return r
}
function webLine(line,known=[],me='',major=false){
 const r=parseBaseLine(line,known,me)
 // When a pasted line has both a title and a parenthesized note, preserve both.
 const edition=line.match(editionPattern)?.[0]
 if(edition&&!r.note.includes(edition))r.note=[edition,r.note].filter(Boolean).join(' · ')
 r.note=keepHeadcount(r.note,line)
 return {...r,count:null,extra:r.extra==='部分名单待补'?'':r.extra,tags:emojis(line),kind:gatheringKind(major,r.note)}
}

function parseBaseLine(line,known=[],me=''){
 line=renamePeople(line)
 let s=line.trim(), start=today(),end=start
 const match=s.match(/^(\d{4})[./-](\d{1,2})[./-](\d{1,2})(?:\s*[-~～—至]\s*(?:(\d{4})[./-])?(?:(\d{1,2})[./-])?(\d{1,2}))?/)
 if(match){
   const [full,y,m,d,ey,em,ed]=match
   start=y+'-'+pad(m)+'-'+pad(d)
   end=ed?(ey||(+y+Number(!!em&&+em<+m)))+'-'+pad(em||m)+'-'+pad(ed):start
   s=s.slice(full.length).trim()
 } else if(s.startsWith('昨天')){start=end=plus(start,-1);s=s.slice(2)}
 const obj={start,end,kind:'meet',people:[],cities:[],locations:[],tags:[],note:'',count:null,missing:[],extra:'',raw:line.trim()}
 if(/^([群历]史[：:\s]|.*四字首次|.*群聊没有名字|.*给群聊命名)/.test(s))return {...obj,kind:'history',note:s}
 const missing=[]
 const count=Number(s.match(/(\d+)人聚齐/)?.[1]||s.match(/(\d+)\/\d+聚齐/)?.[1])||(s.includes('两家四人')?4:null)
 const head=s.replace(/[（(][^）)]*[）)]/g,' ')
 const prefix=head.replace(editionPattern,' ').split(/聚齐|青苹果|[（(]/)[0].replace(/缺(?:席)?\s*[a-z ]+/gi,'')
 const {locations,rest}=extractLocations(prefix,known)
 const cities=uniq(locations.map(regionOf))

 let familyText=prefix
 for(const p of locations)familyText=familyText.replace(p.name,' ')
 const family=familyMembers(familyText.replace(/^我/,me?me+' ':' '),missing)
 const people=family.people
 const tags=emojis(head)
 const extra=family.incomplete?'家属待确认':''
 let note=s.match(/[（(](.*)[）)]/)?.[1]||''
 const tail=s.split('聚齐').slice(1).join('聚齐').split(/[（(]/)[0].replace(/[\p{Extended_Pictographic}\p{Regional_Indicator}\u200d\ufe0f。.,，]/gu,' ').trim()
 if(tail&&!note)note=tail
 const isStory=s.includes('婚礼')
 if((!match&&!family.description)||(!s.includes('聚齐')&&!family.description)||isStory)note=s
 note=familyNote(note,family.description)
 if(count>people.length&&!extra) obj.extra='部分名单待补'
 return {...obj,kind:isStory?'story':'meet',people,locations,cities,missing,tags,extra:extra||obj.extra,note,count}
}
function sanitize(input){input=normalizeEntry(input)
 const {start,end,kind,count}=input
 if(!valid(start)||!valid(end)||delta(start,end)<0||delta(start,end)>366)throw Error('请检查起止日期，单条记录最长 367 天')
 if(!['meet','apple','story','history'].includes(kind))throw Error('类型无效')
 const o={start,end,kind,count}
 if(input.photos!=null){
  if(!Array.isArray(input.photos)||input.photos.length>60||input.photos.some(id=>typeof id!=='string'||!/^[0-9a-f]{64}$/.test(id)))throw Error('图片标识无效')
  o.photos=uniq(input.photos)
 }
 for(const key of ['people','tags','missing']){
  if(!Array.isArray(input[key])||input[key].length>60||input[key].some(x=>typeof x!=='string'||!x.trim()||x.length>35||/[\u0000-\u001f]/.test(x)))throw Error('请检查成员、地点或标签')
  o[key]=uniq(input[key].map(x=>x.trim()))
 }
 if(!Array.isArray(input.locations)||input.locations.length>20)throw Error('请检查地点')
 o.locations=uniq(input.locations.map(({name})=>{
  if(typeof name!=='string'||!name.trim()||name.length>48)throw Error('请检查地点名称')
  return name.trim()
 })).map(name=>{const item=input.locations.find(p=>p.name===name);return typeof item?.region==='string'&&item.region.length<=64&&item.region?{name,region:item.region}:locate(name)})
 o.cities=uniq(o.locations.map(regionOf));o.people=uniq(o.people.map(canonicalPerson)).sort(order);o.missing=uniq(o.missing.map(canonicalPerson)).sort(order)
 if(o.missing.some(p=>o.people.includes(p)))throw Error('同一人不能同时出席和缺席')
 if(count!==null&&(!Number.isInteger(count)||count<Math.max(1,o.people.length)||count>999))throw Error('总人数不能小于已选人数')
 for(const key of ['note','extra','raw']){
   if(typeof input[key]!=='string'||input[key].length>1600)throw Error('请检查备注长度')
   o[key]=renamePeople(input[key].trim())
 }
 if(familyPattern.test(o.extra)&&o.raw){
  const family=familyMembers(o.raw.split(/聚齐|（|\(/)[0],o.missing)
  const together=uniq([...o.people,...family.people.filter(p=>Object.values(directory.partners).includes(p))])
  if(family.description&&(!count||together.length<=count)){
   o.people=together.sort(order);o.note=familyNote(o.note,o.extra)
   o.extra=family.incomplete?'家属待确认':''
  }
 }
 if(kind==='meet'&&!o.people.length&&!o.count)throw Error('请先选择或输入人物')
 if(kind==='history'&&!o.note)throw Error('请填写历史内容')
 return o
}
const sizeOf=r=>r.people.length||null

function initial(){return {q:'',year:'',from:'',to:'',people:[],cities:[],tags:[],exact:false,size:'',day:'',weekday:'',month:'',point:'',pin:''}}
function matches(r,f){
 const m=r.start.slice(5,7), y=r.start.slice(0,4)
 const text=[r.note,r.extra,...r.locations.flatMap(p=>[p.name,...searchNames(index.get(p.name.toLowerCase())||p)]),...r.cities,...r.people,...r.tags,r.start,r.end].join(' ').replaceAll('\ufe0f','').toLowerCase()
 const n=sizeOf(r)
 return (!f.pin||r.locations.some(p=>pointName(p)===f.pin))&&(!f.year||f.year===y)&&(!f.from||r.end>=f.from)&&(!f.to||r.start<=f.to)
 &&(!f.month||f.month===m)&&(!f.day||(r.start<=f.day&&r.end>=f.day))&&(!f.point||r.start===f.point)
 &&(!f.weekday||+f.weekday===new Date(r.start).getUTCDay())
 &&(!f.size||(f.size==='?'?n===null:f.size==='8+'?n>=8:n===+f.size))
 &&f.people.every(p=>r.people.includes(p))&&(!f.exact||!f.people.length||n===f.people.length&&r.people.length===n)
 &&(!f.cities.length||f.cities.some(c=>r.cities.includes(c)))&&f.tags.every(t=>r.tags.includes(t))

 &&renamePeople(f.q.trim()).replaceAll('\ufe0f','').toLowerCase().split(/\s+/).every(t=>text.includes(t))
}


const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
const icon=(k,n=18)=>`<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[k]||''}</svg>`
const logo="<svg width=\"33\" height=\"34\" viewBox=\"0 0 42 44\" fill=\"none\" aria-hidden=\"true\"><path d=\"M20.8 12C19 5 25.4.6 32 1.6 32 8 28.1 12 20.8 12Z\" fill=\"#83bc47\"/><path d=\"M20.7 14.5C5 5.8-2.8 23.8 8.8 38.6 13 44 17 40 21 40s8.5 4 12.5-1.4C45 23.8 36.8 6 20.7 14.5Z\" fill=\"#027453\"/></svg>"
const week='日一二三四五六'
const btn=(action,body,cl='',value='',aria='')=>`<button type="button" class="${cl}" data-a="${action}" data-v="${esc(value)}" ${aria?`aria-label="${esc(aria)}" title="${esc(aria)}"`:''}>${body}</button>`
const iBtn=(a,i,aria,v='')=>btn(a,icon(i,21),'iconbtn',v,aria)
const empty=(msg='没有符合条件的记录')=>`<div class="blank">${icon('search',28)}<strong>${msg}</strong>${btn('clear','清空筛选','textbtn')}</div>`
const groupBy=(a,fn)=>{const map=new Map();for(const r of a){const k=fn(r);if(!map.has(k))map.set(k,[]);map.get(k).push(r)}return [...map]}
const rank=(rows,fn)=>{const m=new Map();for(const r of rows)for(const k of uniq(fn(r)))m.set(k,(m.get(k)||0)+1);return [...m].sort((a,b)=>b[1]-a[1]||order(a[0],b[0]))}
function dayCount(a){return uniq(a.flatMap(r=>dates(r.start,r.end))).length}
function totalText(r){return r.people.length?r.people.length+' 人':'未列出席名单'}

const timeString=(r,long=false)=>{
 const d=r.start.slice(0,7)===r.end.slice(0,7)?8:r.start.slice(0,4)===r.end.slice(0,4)?5:0
 return (r.start.slice(long?0:8)+(r.end!==r.start?' – '+r.end.slice(d):'')).replaceAll('-','.')
}
const dayLabel=r=>'周'+week[new Date(r.start).getUTCDay()]+(r.end===r.start?'':' · '+(1+delta(r.start,r.end))+' 天')
function summary(rows){rows=rows.filter(inStats)
 let places=uniq(rows.flatMap(r=>r.cities)).filter(mapped).length
 const num=(n,label,desc)=>`<div><span>${label}</span><strong>${n}</strong><small>${desc}</small></div>`
 return `<section class="summary"><svg class="lines" aria-hidden="true" viewBox="0 0 370 140">${Array.from({length:26},(_,i)=>`<path d="M${260+i*6} -30Q${160+i*6} ${28+i*2} ${300+i*7} ${61+i*1.6}T${180+i*6} 175" />`).join('')}</svg>${num(rows.length,'聚齐场次','场')}${num(dayCount(rows),'聚齐天数','天')}${num(places,'点亮区域','处')}</section>`
}
const statsStart='2023-01-01'
const inStats=r=>r.start>=statsStart
function attendanceOrder(people){
 const totals=new Map(people)
 // Guest rows are already ordered by frequency, then by name.
 return [...core.map(p=>[p,totals.get(p)||0]),...people.filter(([p])=>!core.includes(p))]
}

function placeTitle(r){
 return uniq(r.locations.map(p=>lookup(geo.world,p.region)?p.region:pointName(p))).join(' · ')
}
function titleOf(r){
 if(r.kind==='apple')return ('青苹果 '+editionText(r.note)).trim()
 if(r.kind==='story')return r.note.split(/[，,（(]/)[0].slice(0,25)||placeTitle(r)||'大事件'
 return placeTitle(r)||'地点待补'
}
function persons(r){
 if(r.people.length)return r.people.join('  ')
 return ''
}
function timeline(rows){
 if(!rows.length)return empty()
 return groupBy(rows,r=>r.start.slice(0,7)).map(([m,rs])=>`<section class="month"><h3>${m.slice(0,4)} 年 ${+m.slice(5)} 月 <span>${rs.length} 场</span></h3><div class="panel">${rs.map(r=>{
 const isApple=r.kind==='apple',title=placeTitle(r)||(isApple?titleOf(r):'地点待补')
 const note=isApple&&!placeTitle(r)?r.note.replace(editionPattern,'').replace(/^\s*·\s*/,'').trim():r.kind==='meet'?[r.extra,r.note].filter(Boolean).join(' · '):r.note
 const visible=r.tags.slice(0,5)
 const t=visible.map(x=>`<span>${esc(x)}</span>`).join('')+(r.tags.length>visible.length?`<small>+${r.tags.length-visible.length}</small>`:'')
 const crossMonth=r.start.slice(0,7)!==r.end.slice(0,7)
 return `<button class="row${r.photos?.length?' hasphotos':''}" data-a="event" data-v="${esc(r.id)}"><span class="date"><b>${crossMonth?r.start.slice(8):timeString(r)}</b><small>${crossMonth?'至 '+r.end.slice(5).replace('-','.'):dayLabel(r)}</small></span><span class="info"><strong>${esc(title)}</strong><span class="people">${esc(persons(r))}</span></span><span class="emojis">${t}</span><span class="remark">${esc(note)}</span>${icon('chevron-right',16)}</button>${r.photos?.length?photoStrip(r,false):''}`
 }).join('')}</div></section>`).join('')
}
function apples(rows){
 const events=rows.filter(r=>r.kind==='apple').sort((a,b)=>a.start.localeCompare(b.start)||a.id.localeCompare(b.id))
 const header=core.map(p=>`<b>${esc(p)}</b>`).join('')
 const cells=events.map(r=>{
  const edition=editionText(r.note)
  const cell=p=>btn('event',r.people.includes(p)?'●':'','cell '+(r.people.includes(p)?'hit':'miss'),r.id,titleOf(r)+' '+p)
  return `<b>${esc(edition)}</b>`+core.map(cell).join('')
 }).join('')
 return `<div class="panel block"><h2>青苹果历届出席</h2><div class="matrix apple" style="--first:40px;grid-template-columns:40px repeat(${core.length},minmax(0,1fr))"><b>届次</b>${header}${cells}</div></div>`
}
function historyPage(records){
 const rows=records.filter(r=>r.kind!=='meet').sort((a,b)=>a.start.localeCompare(b.start)||a.id.localeCompare(b.id))
 const entries=rows.map(r=>{
   const where=placeTitle(r)
   const heading=[r.start.replaceAll('-','.'),where].filter(Boolean).join(' · ')
   const text=r.note||titleOf(r)
   return `<article class="history-event">
    ${btn('event',`<small>${esc(heading)}</small><strong>${esc(text)}</strong>`,'story '+(r.kind==='apple'?'green':''),r.id)}
    ${r.photos?.length?photoStrip(r,false):''}
   </article>`
 }).join('')
 const matrix=core.length&&rows.some(r=>r.kind==='apple')?apples(records):''
 return `<div class="two history"><section><h3>大事记 <span>${rows.length} 条</span></h3><div class="panel stories">${entries||'<div class="blank">还没有大事件</div>'}</div></section>
 <aside>${matrix}</aside></div>`
}


function bars(list,type,format=x=>x,scope={}){
 const max=Math.max(1,...list.map(l=>l[1]))
 return `<div class="bars">${list.map(([s,n])=>btn('drill',`<span>${esc(format(s))}</span><i><em style="width:${n/max*100}%"></em></i><b>${n}</b>`,'bar',JSON.stringify({...scope,[type]:s}))).join('')}</div>`
}
function panel(title,body,add=''){return `<section class="panel block"><h2>${title}${add}</h2>${body}</section>`}

const pairModes={n:'同场次数',last:'最近同场',days:'距今天数'}
let pairSelection=new Set(core)

function pairOptions(day){
 const totals=rank(meetings().filter(r=>inStats(r)&&r.start<=day),r=>r.people)
 return attendanceOrder(totals)
}

function pairTable(rows,names,day){
 // One shared object for the two mirrored cells. Count each event only once.
 const index=new Map(names.map((name,i)=>[name,i]))
 const grid=names.map(()=>names.map(()=>null))
 const entries=[]
 for(const event of rows){
  const people=uniq(event.people).filter(p=>index.has(p)).map(p=>index.get(p))
  const end=event.start>day?'':event.end>day?day:event.end
  for(let x=0;x<people.length;x++)for(let y=x+1;y<people.length;y++){
   const a=people[x],b=people[y]
   if(!grid[a][b]){
    grid[a][b]=grid[b][a]={n:0,last:'',days:null}
    entries.push(grid[a][b])
   }
   const pair=grid[a][b]
   pair.n++
   if(end>pair.last)pair.last=end
  }
 }
 let maxCount=1,near=Infinity,far=0
 for(const entry of entries){
  maxCount=Math.max(maxCount,entry.n)
  if(!entry.last)continue
  entry.days=delta(entry.last,day)
  near=Math.min(near,entry.days)
  far=Math.max(far,entry.days)
 }
 function strength(item,mode){
  if(mode==='n')return item.n/maxCount
  if(item.days==null)return null
  // Normalize valid pairs on this view, with more contrast near the latest date.
  return near===far?1:1-Math.sqrt((item.days-near)/(far-near))
 }
 return {grid,strength}
}

function pairColor(t){
 const rgb=[237,247,242].map((start,i)=>Math.round(start+([0,100,72][i]-start)*t))
 const light=rgb.reduce((v,c,i)=>v+[.2126,.7152,.0722][i]*Math.pow((c/255+.055)/1.055,2.4),0)
 return `background-color:rgb(${rgb.join(',')});color:${light<.18?'#fff':light<.33?'#02130e':'#11543e'}`
}

function matrix(rows,mode='n'){
 const day=today(),options=pairOptions(day)
 const people=options.filter(([p])=>pairSelection.has(p)).map(([p])=>p)
 const {grid,strength}=pairTable(rows,people,day)
 const tabs=Object.entries(pairModes).map(([k,v])=>btn('metric',v,k===mode?'active':'',k)).join('')
 const add=btn('pairPeople',icon('users-round',16)+'人物','textbtn pair-more')
 const labels=people.map(p=>`<b class="pair-top" title="${esc(p)}">${esc(p)}</b>`).join('')
 const cells=people.map((p,i)=>`<b class="pair-left" title="${esc(p)}">${esc(p)}</b>`+people.map((q,j)=>{
  if(i===j)return '<i class="pair-self" aria-hidden="true">·</i>'
  const item=grid[i][j]
  const tone=item?strength(item,mode):null
  if(tone==null)return `<span class="pair-empty" aria-label="${esc(p+' + '+q)} 无同场记录">${mode==='n'?'0':'–'}</span>`
  const label=mode==='last'?item.last:mode==='days'?item.days+' 天':item.n+' 次'
  const value=mode==='last'?`<span>${item.last.slice(2,4)}年<br>${item.last.slice(5).replace('-','/')}</span>`:String(item[mode])
  const title=esc(`${p} + ${q} ${pairModes[mode]} ${label}`)
  return `<button class="cell${mode==='last'?' pair-date':''}" style="${pairColor(tone)}" data-a="drill" data-v="${esc(JSON.stringify({pair:[p,q]}))}" aria-label="${title}" title="${title}">${value}</button>`
 }).join('')).join('')
 return `<section id="pair-card" class="panel block" data-day="${day}"><h2>双人记录${add}</h2>
 <div class="switch">${tabs}</div>
 <div class="matrix pair-matrix" style="--columns:${people.length}" aria-label="${pairModes[mode]}" tabindex="0">
 <b class="pair-left pair-top"></b>${labels}${cells}</div></section>`
}

function choosePairs(){
 const options=pairOptions(today())
 const group=items=>`<div class="pair-choices">${items.map(([name,n])=>
  `<label class="pair-choice"><input type="checkbox" value="${esc(name)}" ${pairSelection.has(name)?'checked':''}><span><b>${esc(name)}</b><small>${n} 场</small></span></label>`).join('')}</div>`
 const more=options.slice(core.length)
 const body=group(options.slice(0,core.length))+(more.length?'<h4>更多</h4>'+group(more):'')
 modal('人物',body,secondary('pairClear','清空')+secondary('pairDefault','默认八人')+primary('pairApply','确定'))
 sheet.querySelector('.inside').addEventListener('change',checkPairChoices)
 checkPairChoices()
}
function checkPairChoices(){
 const apply=sheet.querySelector('[data-a="pairApply"]')
 apply.disabled=sheet.querySelectorAll('.pair-choice input:checked').length<2
 apply.textContent=apply.disabled?'至少选 2 人':'确定'
}

function refreshPairs(reveal=false){
 const el=$('#pair-card'),grid=el?.querySelector('.pair-matrix')
 if(!grid)return
 const x=grid.scrollLeft,y=grid.scrollTop
 el.outerHTML=matrix(matched(),metric)
 const next=$('.pair-matrix')
 next.scrollLeft=reveal?next.scrollWidth:x
 next.scrollTop=reveal?0:y
 if(reveal){
  const box=$('#pair-card').getBoundingClientRect()
  const top=document.querySelector('header').getBoundingClientRect().bottom+8
  const bottom=innerHeight-document.querySelector('nav.mobile').getBoundingClientRect().height-10
  if(box.bottom>bottom&&box.top>top)window.scrollBy(0,Math.min(box.bottom-bottom,box.top-top))
 }
}
function pairPosition(){
 const grid=$('.pair-matrix')
 return grid?[grid.scrollLeft,grid.scrollTop]:null
}
function restorePairPosition(pos){
 const grid=$('.pair-matrix')
 if(pos&&grid)grid.scrollTo(...pos)
}
function updatePairs(action,value){
 if(action==='metric'){metric=value;refreshPairs()}
 if(action==='pairPeople')choosePairs()
 if(action==='pairClear'||action==='pairDefault'){
  for(const box of sheet.querySelectorAll('.pair-choice input'))box.checked=action==='pairDefault'&&core.includes(box.value)
  checkPairChoices()
 }
 if(action==='pairApply'){
  const picked=new Set([...sheet.querySelectorAll('.pair-choice input:checked')].map(t=>t.value))
  if(picked.size<2)return
  const reveal=[...picked].some(p=>!core.includes(p)&&!pairSelection.has(p))
  pairSelection=picked
  close()
  refreshPairs(reveal)
 }
}
// Keep a long-open view current across midnight in the same time zone as event dates.
function checkPairDay(){
 const card=$('#pair-card')
 if(card&&card.dataset.day!==today())refreshPairs()
}
function schedulePairDay(){
 const ms=86400000-((Date.now()+28800000)%86400000)
 setTimeout(()=>{checkPairDay();schedulePairDay()},ms+100)
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkPairDay()})
schedulePairDay()


function currentStats(rows){
 return [rank(rows,r=>r.people),rank(rows,r=>r.cities),rank(rows,r=>r.tags)]
}


const p2=(k,v)=>btn('drill',esc(v),'chip',JSON.stringify(k))
const counts=(rows,get,keys)=>keys.map(k=>[k,rows.filter(r=>get(r)===k).length])
const monthNums=Array.from({length:12},(_,i)=>pad(i+1))
function histogram(rows){
 const yearsList=uniq(rows.map(r=>r.start.slice(0,4))).sort()
 const data=yearsList.length>1?counts(rows,r=>r.start.slice(0,4),yearsList):counts(rows,r=>r.start.slice(5,7),monthNums)
 const max=Math.max(...data.map(d=>d[1]),1)
 return `<div class="hist">${data.map(([s,n])=>btn('drill',`<b>${n||''}</b><i style="height:${n/max*105}px"></i><small>${s.length===4?s:+s}</small>`,'col',JSON.stringify({[s.length===4?'year':'month']:s}))).join('')}</div>`
}
function calendar(rows){
 let years=uniq(rows.map(r=>r.start.slice(0,4))).sort().reverse()
 let y=years.includes(calendarYear)?calendarYear:years[0]
 const c=new Map(groupBy(rows,r=>r.start))
 const days=dates(y+'-01-01',y+'-12-31'), shift=(new Date(days[0]).getUTCDay()+6)%7
 const html=`<div class="cal"><div>${'<i></i>'.repeat(shift)}${days.map((d,i)=>{
 const n=c.get(d)?.length||0
 const m=+d.slice(5,7)
 return `<span class="${n?'busy':''}" style="background:${n>1?'#03503e':n?'#29a67b':m%2?'#e8eeea':'#f1f4f2'}"${n?` data-a="drill" data-v="${esc(JSON.stringify({point:d}))}" role="button" tabindex="0" aria-label="${d} ${n} 场"`:''} title="${d} · ${n} 场"></span>`
 }).join('')}</div><div class="months">${monthNums.map(s=>`<small>${+s}</small>`).join('')}</div></div><p class="muted"><i class="sw"></i> 1 场　<i class="sw dark"></i> 2 场及以上</p>`
 return panel('日历热力图',html,`<select id="calyear" aria-label="热力图年份">${years.map(k=>`<option ${k===y?'selected':''}>${k}</option>`).join('')}</select>`)
}
function statPage(rows){
 const tabs=['概览','成员','地点','活动']
 let head=`<nav class="statnav">${tabs.map(k=>btn('stat',k,k===stat?'active':'',k)).join('')}</nav>`
 if(!rows.length)return head+empty()
 const [people,cities,tags]=currentStats(rows)
 const attendanceRows=attendanceOrder(people)
 const years=uniq(rows.map(r=>r.start.slice(0,4))).sort()
 function breakdown(keys,fac,field){
  return `<div class="scrolltable"><table><thead><tr><th>${field==='people'?'成员':'地点'}</th>${years.map(t=>`<th>${t.slice(2)}年</th>`).join('')}<th>合计</th></tr></thead><tbody>${keys.map(([k,n])=>`<tr><th>${esc(k)}</th>${years.map(y=>{
   const cnt=rows.filter(r=>fac(r,k)&&r.start.startsWith(y)).length
   return `<td>${cnt?btn('drill',cnt,'',JSON.stringify({[field]:k,year:y})):'·'}</td>`
  }).join('')}<td>${n?btn('drill',n,'',JSON.stringify({[field]:k})):'0'}</td></tr>`).join('')}</tbody></table></div>`
 }
 const grid=(a,b)=>head+`<div class="two"><div>${a}</div><div>${b}</div></div>`
 if(stat==='概览'){
   const n=rows.filter(r=>sizeOf(r)!=null).reduce((s,r)=>s+sizeOf(r),0)
   const u=rows.filter(r=>sizeOf(r)==null).length
   const sizes=rank(rows,r=>[sizeOf(r)===null?'?':sizeOf(r)>=8?'8+':String(sizeOf(r))]).sort((a,b)=>a[0].localeCompare(b[0],'en',{numeric:true}))
   const byWeek=counts(rows,r=>String(new Date(r.start).getUTCDay()),['1','2','3','4','5','6','0'])
   return grid(panel(years.length>1?'年度聚会':'月度聚会',histogram(rows),'<small>单位 · 场</small>')+calendar(rows)+panel('聚会人数',bars(sizes,'size',x=>x==='?'?'未列名单':x+' 人')+`<p class="muted">共 ${n} 人次</p>`),panel('星期分布',bars(byWeek,'weekday',x=>'周'+week[x]))+panel('月份分布',bars(counts(rows,r=>r.start.slice(5,7),monthNums),'month',x=>+x+' 月')))
 }
 if(stat==='成员')return grid(matrix(rows,metric)+panel('历年出席',breakdown(attendanceRows,(r,k)=>r.people.includes(k),'people')),panel('出席场次',bars(people,'people'))+panel('到过的地点',bars(people.map(([p])=>[p,uniq(rows.filter(r=>r.people.includes(p)).flatMap(r=>r.cities)).length]).sort((a,b)=>b[1]-a[1]||order(a[0],b[0])),'people')))
 if(stat==='地点'){
  let k=cities.some(([x])=>x===statCity)?statCity:cities[0]?.[0]
  return grid(panel('各地场次',bars(cities,'cities')+`<p class="muted">${rows.filter(r=>!r.cities.length).length} 场未填地点</p>`)+panel('历年场次',breakdown(cities,(r,k)=>r.cities.includes(k),'cities')),k?panel('当地成员',bars(rank(rows.filter(r=>r.cities.includes(k)),r=>r.people),'people',x=>x,{cities:k}),`<select aria-label="选择地点" id="statcity">${cities.map(([c])=>`<option ${k===c?'selected':''}>${esc(c)}</option>`).join('')}</select>`):'')
 }
 const pairs=rank(rows,r=>{const t=[...r.tags].sort();return t.flatMap((a,i)=>t.slice(i+1).map(b=>JSON.stringify([a,b])))})
 const first=tags[0]?.[1]||1
 const cloud=`<div class="cloud">${tags.slice(0,24).map(([s,n])=>`<button data-a="drill" data-v="${esc(JSON.stringify({tags:s}))}" style="font-size:${12+Math.sqrt(n/first)*12}px">${esc(s)} <small>${n}</small></button>`).join('')}</div>`
 return grid(panel('活动分布',cloud+``)+panel('常见组合',pairs.slice(0,12).map(([p,n])=>btn('drill',`<span>${esc(JSON.parse(p).join(' + '))}</span><b>${n} 场</b>`,'line',JSON.stringify({tags:JSON.parse(p)}))).join('')||'<small>暂无组合</small>'),panel('标签场次',bars(tags,'tags')))
}

const $=s=>document.querySelector(s)
const clone=x=>JSON.parse(JSON.stringify(x))
let all=[],log=[]
function readBundle(blob){
 if(blob.changes===undefined)blob.changes=[]
 if(blob.format!=='djql-1'||!Array.isArray(blob.records)||!Array.isArray(blob.changes))throw Error('共享记录格式错误')
 const verify=r=>{if(!r||typeof r.id!=='string'||!/^[a-zA-Z0-9_-]{1,60}$/.test(r.id))throw Error('记录编号无效');const item={...sanitize(r),id:r.id}
 if(Number.isSafeInteger(r.photoCount)&&r.photoCount>item.photos.length&&r.photoCount<=60)item.photoCount=r.photoCount
 return item}
 const data=blob.records.map(verify)
 if(uniq(data.map(x=>x.id)).length!==data.length)throw Error('编号重复')
 const changes=blob.changes.map(x=>({date:String(x.date),old:x.old?verify(x.old):null,after:x.after?verify(x.after):null})).filter(e=>e.after||e.old)
 return {data,changes}
}
{const b=readBundle({...snap,format:'djql-1'});all=b.data;log=b.changes}
let page='feed',f=initial(),stat='概览',statCity='',metric='n',calendarYear='',wideMap=false,frame=null,timer=null,selectedPlace='',back=null,scrollAt=0
let searchOpen=false,editing=null,draft=null,pending=null,noticeTimer
const tabs=[['feed','list','记录'],['stats','chart-no-axes-column','统计'],['map','map','地图'],['history','book-open','历史']]
const app=$('#app'),sheet=$('#sheet')
const used=r=>r.kind!=='history'
const meetings=()=>all.filter(used).sort(newest)
const matched=()=>meetings().filter(r=>((page==='feed'&&!back)||inStats(r))&&(!f.only||f.only.includes(r.id))&&matches(r,f))
const get=id=>all.find(r=>r.id===id)
const years=()=>uniq(meetings().filter(inStats).map(r=>r.start.slice(0,4))).sort().reverse()



function toast(msg){clearTimeout(noticeTimer);$('#notification').textContent=msg;$('#notification').hidden=false;noticeTimer=setTimeout(()=>$('#notification').hidden=true,3000)}
function goTop(){window.scrollTo(0,0)}
function mutate(id,next){return saveCloud(id,next)}
function resetFrame(){pendingFocus=null;camera=null;focusId='';clearInterval(timer);timer=null;frame=null;selectedPlace=''}
function nav(k){return tabs.map(([id,i,t],idx)=>(idx===2&&k==='mobile'?btn('add',icon('plus',26),'newround','','记录'):'')+btn('tab',icon(i,19)+t,id===page?'active':'',id)).join('')}
function render(){
 if(page!=='feed'||feedMode!=='photos'){gallery=[];albumMonths=[];wallLayout=null}
 const rr=matched()
 app.innerHTML=`<header><div class="wrap"><button class="brand" data-a="home">${logo}都聚齐了</button><nav class="desktop">${nav('desktop')}</nav><div class="tools">${iBtn('refresh','refresh-cw','同步记录')}${iBtn('search','search','搜索记录')}${iBtn('menu','ellipsis','更多选项')}${btn('add',icon('plus')+'记录','primary desktop')}</div></div></header>
 <main class="wrap"><div id="photo-queue" hidden></div>
 ${page==='history'?historyPage(all):`
 ${mapBack&&page==='map'?btn('mapBack',icon('arrow-left',17)+'返回记录','textbtn back'):''}${back?btn('back',icon('arrow-left',17)+'返回'+(back.page==='map'?'地图':'统计'),'textbtn back'):''}
 ${searchOpen||f.q?`<div class="searchbox">${icon('search')}<input type="search" id="q" value="${esc(f.q)}" placeholder="搜索地点、成员、活动、备注…" aria-label="搜索">${iBtn('stopsearch','x','关闭搜索')}</div>`:''}
 ${page==='feed'?viewSwitch():''}<div id="summary" ${page==='feed'&&feedMode==='photos'?'hidden':''}>${summary(rr)}</div><div id="filters">${filters()}</div><div id="content">${content(rr)}</div>`}
 ${releaseFooter()}</main><nav class="mobile">${nav('mobile')}</nav>`
 showDrafts()
}
function content(rr){return page==='stats'?statPage(rr):page==='map'?renderMap(rr):feedMode==='photos'?wall(rr):timeline(rr)}
function filters(){
 const labelsF={year:f.year?f.year+' 年':'全部年份',people:f.people.length?f.people.join(' + ')+(f.exact?' 仅':''):'成员',cities:f.cities.join(' / ')||'地点',tags:f.tags.join(' + ')||'活动'}
 const is=Object.keys(f).some(k=>Array.isArray(f[k])?f[k].length:f[k])
 const rest=[f.from&&'从 '+f.from,f.to&&'至 '+f.to,f.size&&(f.size==='?'?'未列名单':f.size+' 人'),f.weekday&&'周'+week[+f.weekday],f.month&&+f.month+' 月',f.point,f.pin].filter(Boolean)
 return `<div class="filters">${Object.entries(labelsF).map(([k,v])=>btn('filter',`<span>${esc(v)}</span>`+icon('chevron-down',13),'select '+(f[k].length?'on':''),k)).join('')}${btn('filter',icon('sliders-horizontal',18),'select more '+(rest.length?'on':''),'more','更多筛选')}</div>${is?`<div class="filtered"><span>${rest.length?esc(rest.join(' · ')):f.exact?'仅所选':'已筛选'}</span>${btn('clear','清空筛选 '+icon('x',14),'textbtn')}</div>`:''}`
}
function modal(name,html,foot='',sub=false){
 sheet.innerHTML=`<div class="shade" data-a="close"></div><section class="sheetcard" role="dialog" aria-modal="true" aria-label="${esc(name)}"><div class="sheethead">${sub?iBtn('toMenu','arrow-left','返回'):''}<h2>${esc(name)}</h2>${iBtn('close','x','关闭')}</div><div class="inside">${html}</div>${foot?`<div class="sheetfoot">${foot}</div>`:''}</section>`
 document.body.classList.add('locked')
 app.inert=true
 sheet.hidden=false
 $('.sheethead button:last-child').focus({preventScroll:true})
}
function close(){if($('#pasted')){$('#notification').hidden=true;clearTimeout(noticeTimer)}sheet.hidden=true;sheet.innerHTML='';app.inert=false;document.body.classList.remove('locked')}
const primary=(a,t,v='')=>btn(a,t,'primary',v)
const secondary=(a,t,v='')=>btn(a,t,'secondary',v)
const choices=(arr,current,a,format=x=>x)=>`<div class="choices">${arr.map(k=>btn(a,esc(format(k)),`chip ${current.includes(k)?'on':''}`,k)).join('')}</div>`
const field=(id,t,v='',type='text',placeholder='')=>`<label class="field">${esc(t)}<input type="${type}" id="${id}" value="${esc(v)}" placeholder="${esc(placeholder)}" ${type==='number'?'min="1" max="999" inputmode="numeric"':''}></label>`
function filterDialog(k){
 draft=clone(f);draft.field=k
 let body=''
 if(k==='year')body=choices(['',...years()],[f.year],'choose',x=>x?x+' 年':'全部年份')
 if(k==='people')body=`<div class="switch" id="exact">${btn('exact','包含所选',!f.exact?'active':'','no')}${btn('exact','仅所选',f.exact?'active':'','yes')}</div>`+choices(core,f.people,'choose')+'<h4>更多</h4>'+choices(morePeople(),f.people,'choose')
 if(k==='cities')body=choices(citiesList(),f.cities,'choose')
 if(k==='tags')body=choices(tagsList(),f.tags,'choose')
 if(k==='more')body=moreFilters()
 modal(({year:'年份',cities:'地点',people:'成员',tags:'活动标签',more:'更多筛选'})[k],body,secondary('resetfilter','重置')+primary('apply','确定'))
}
function applyFilter(reset){
 const k=draft.field;delete draft.field
 if(k==='more'){
  if($('#to').value&&$('#from').value>$('#to').value&&!reset)return toast('开始日期不能晚于结束日期')
  draft.from=$('#from').value;draft.to=$('#to').value
  if(reset)for(const key of ['from','to','size','weekday','month','point'])draft[key]=''
 }else if(reset){draft[k]=initial()[k];if(k==='people')draft.exact=false}
 f=draft;resetFrame();close();render();goTop()
}
function drill(data,remember=true){
 if(page!=='feed')feedMode='list'
 if(remember&&page!=='feed'){back={page,f:clone(f),pos:window.scrollY,pairPos:pairPosition(),progress:page==='map'?frame:null}}
 if(data.pair){data.people=uniq([...f.people,...data.pair]).sort(order);delete data.pair}
 for(const k of ['cities','people','tags'])if(data[k]&&!Array.isArray(data[k]))data[k]=k==='cities'?[data[k]]:uniq([...f[k],data[k]])
 if(page==='map'&&frame!=null)data.only=matched().slice().reverse().slice(0,frame).map(r=>r.id)
 Object.assign(f,data);resetFrame();page='feed';render();goTop()
}
function menu(){
 const line=(k,i,v)=>btn(k,icon(i,19)+`<span>${v}</span>`+icon('chevron-right',16),'menuline')
 modal('更多',line('versions','history','修改历史与恢复')+line('announcements','file-text','更新公告')+line('exit','arrow-left','退出登录')+line('rules','info','统计口径与隐私')+
 `<p class="muted">移除照片后，私有仓库和历史中可能仍有副本。</p>`)
}
function versions(){
 modal('修改历史',log.map(({date,old,after},i)=>`<div class="version"><div><b>${old?after?'编辑':'删除':'新增'} · ${esc(titleOf(old||after))}</b><small>${esc((old||after).start)}　${esc(date)}</small></div>${btn('recover','回退','secondary',i)}</div>`).join('')||'<p>还没有修改记录。</p>','',true)
}

function moreFilters(){
 const sizes=['','2','3','4','5','6','7','8+']
 // A chart link can target a size that isn't offered in this dialog.
 if(!sizes.includes(draft.size))draft.size=''
 return `<div class="half">${field('from','开始日期',draft.from,'date')}${field('to','结束日期',draft.to,'date')}</div>
 <div class="size-options"><h4>参与人数</h4>${choices(sizes,[draft.size],'size',v=>v?v+' 人':'全部')}</div>`
}

function detail(r){
 if(!r)return
 if(partialAlbum(r))return openAlbum(r)
 const line=(k,v)=>v?`<div class="data"><small>${k}</small><div>${v}</div></div>`:''
 const show=(k,v,t)=>btn('detailfilter',esc(t||v),'chip',JSON.stringify({[k]:v}))
 const origin=r.kind==='history'
 modal(origin?'历史纪事':titleOf(r),
 `<p class="datebig">${timeString(r,true)}　${dayLabel(r)}</p>`+
 line('地点',r.locations.map(p=>show('pin',pointName(p),pointName(p)+(p.region!==pointName(p)?' · '+p.region:''))).join(''))+
 line('地图',r.cities.filter(mapped).map(k=>btn('locate',icon('map-pin',15)+'在地图上看'+(r.cities.length>1?' · '+esc(k):''),'textbtn locate',JSON.stringify([r.id,k]))).join(''))+
 line('人物',r.people.map(p=>show('people',p)).join(''))+
 (origin||!r.people.length?'':line('人数',esc(totalText(r))))+
 line('活动',r.tags.map(t=>show('tags',t)).join(''))+
 line('备注',esc(r.note))+`<div class="event-actions">${btn('shareEvent',icon('share',16)+'分享聚会','textbtn',r.id)}</div>`+album(r)+
 (r.raw?`<details><summary>查看录入原文</summary><p>${esc(r.raw)}</p></details>`:''),
 origin?'':btn('remove',icon('trash-2')+'删除','danger',r.id)+primary('edit',icon('pencil',16)+'编辑记录',r.id))
 if(!workingPhoto)showDrafts()
}
const newId=()=>crypto.randomUUID()
let newRecordId=''
function editForm(r=null){
 if(!r)newRecordId=newId()
 if(r?.kind==='history')return detail(r)
 editing=r?clone(r):{id:'',start:today(),end:today(),kind:'meet',people:[],locations:[],cities:[],tags:[],note:'',raw:'',missing:[],extra:'',count:null}
 drawForm()
}
// Recompute on opening a form/filter. Count each value once per saved event.
const frequent=values=>rank(meetings().filter(inStats),values).map(([key])=>key)
const morePeople=()=>frequent(r=>r.people).filter(p=>!core.includes(p))
const citiesList=()=>frequent(r=>r.cities)
const tagsList=()=>frequent(r=>r.tags)
const quickPlaces=()=>frequent(r=>r.locations.map(p=>p.name)).slice(0,5)
const quickActivities=()=>tagsList().slice(0,10)
function showPeople(expand){
 const box=$('#otherPeople'),button=sheet.querySelector('[data-a="others"]')
 if(!box||!button)return
 box.hidden=!expand
 button.textContent=expand?'收起':'＋ 更多'
 button.setAttribute('aria-expanded',String(expand))
 button.setAttribute('aria-controls','otherPeople')
}
function hintPeople(){
 const input=$('#others')
 if(!input)return
 const selected=new Set(split(input.value).map(canonicalPerson))
 sheet.querySelectorAll('[data-a="guest"]').forEach(button=>{
  const active=selected.has(button.dataset.v)
  button.classList.toggle('on',active)
  button.setAttribute('aria-pressed',String(active))
 })
}
function togglePerson(name){
 const input=$('#others')
 const parts=split(input.value)
 const exists=parts.some(p=>canonicalPerson(p)===name)
 input.value=(exists?parts.filter(p=>canonicalPerson(p)!==name):[...parts,name]).join(' ')
 hintPeople()
}
function drawForm(){
 const r=editing
 const other=r.people.filter(p=>!core.includes(p)).join(' ')
 const alwaysShowOthers=other||!core.length
 const initialActivities=activityValues(r.tags,r.note)
 modal(r.id?'编辑记录':'记录',
 `<div class="entry">
 ${!r.id?`<div class="parser"><input id="pasted" aria-label="粘贴一行" placeholder="也可以粘贴原文识别">${btn('parse',icon('clipboard-paste',16)+'识别','textbtn')}</div>`:''}
 <div class="half">${field('start','日期',r.start,'date')}${field('end','结束日期',r.end,'date')}</div>
 <h4>人物 ${core.length?btn('others','＋ 更多','textbtn'):''}</h4>${core.length?choices(core,r.people,'person'):''}
 <div id="otherPeople" ${alwaysShowOthers?'':'hidden'}><label class="field"><input type="text" id="others" aria-label="更多人物" placeholder="输入姓名，多个用空格隔开" value="${esc(other)}" autocomplete="off" autocapitalize="none" spellcheck="false"></label>${choices(morePeople(),r.people,'guest')}</div>
 ${field('otherCity','地点',r.locations.map(p=>p.name).join('、'),'text','城市或国家，多地用顿号隔开')}
 <div id="placeHint" class="muted"></div>
 ${choices(quickPlaces(),[],'placePick')}
 <label class="field">活动<input type="text" id="activity" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="输入 emoji，或点下方快捷添加" value="${esc(initialActivities.join(''))}"></label>
 <div class="activity-quick">${choices(quickActivities(),initialActivities,'tagPick')}</div>
 <label class="field">备注<textarea id="note" rows="1" maxlength="1600" placeholder="选填">${esc(r.note)}</textarea></label>
 <label class="major-control"><span><b>大事件</b><small id="majorHint">同步到历史</small></span><input type="checkbox" role="switch" id="major" aria-label="大事件" ${isMajor(r)?'checked':''}></label>
 </div>`,secondary('close','取消')+primary('commit','保存记录'))
 const header=sheet.querySelector('.sheethead')
 header.insertBefore(sheet.querySelector('.major-control'),header.lastElementChild)
 showPeople(!!alwaysShowOthers)
 hintPeople()
 hintPlaces()
 warmPlaces()
 hintActivities()
}
function hintActivities(){
 const t=$('#activity'),major=$('#major')
 if(!t||!major)return
 const tags=emojis(t.value)
 sheet.querySelectorAll('button[data-a="tagPick"]').forEach(b=>{
  const active=tags.includes(b.dataset.v)
  b.classList.toggle('on',active)
  b.setAttribute('aria-pressed',String(active))
 })
 $('#majorHint').textContent=major.checked?'将同步到历史':'同步到历史'
}
function setActivity(text,finish=false){
 const input=$('#activity')
 const tags=emojis(text)
 const leftover=withoutEmoji(text)
 const partial=leftover&&/^(?:\p{Regional_Indicator}|[0-9*#])$/u.test(leftover)
 if(!finish&&partial){hintActivities();return}
 if(leftover&&!/^[\s,，、]+$/u.test(leftover))toast('活动只收 emoji，文字请写在备注里')
 const value=tags.join('')
 if(input.value!==value)input.value=value
 hintActivities()
}
function toggleActivity(tag){
 const tags=emojis($('#activity').value)
 setActivity((tags.includes(tag)?tags.filter(t=>t!==tag):[...tags,tag]).join(''),true)
}
function commit(){
 const v=k=>$('#'+k).value.trim()
 const picked=[...sheet.querySelectorAll('button[data-a="person"].on')].map(b=>b.dataset.v)
 const others=renamePeople(v('others').toLowerCase())
 const fam=familyMembers(picked.join(' ')+' '+others)
 const people=uniq((familyPattern.test(others)?fam.people:[...picked,...split(others)]).map(canonicalPerson)).sort(order)
 const samePeople=people.length===editing.people.length&&people.every((p,i)=>p===editing.people[i])
 const note=familyNote(v('note'),fam.description)
 const tags=activityValues([v('activity')],note)
 const kind=gatheringKind($('#major').checked,note)
 const oldMajor=editing.id&&isMajor(editing)&&!editing.people.length&&kind!=='meet'
 if(!people.length&&!oldMajor)throw Error('请先选择或输入人物')
 const missing=[]
 const extra=fam.incomplete?'家属待确认':samePeople?editing.extra:''
 const count=null
 const r=sanitize({...editing,start:v('start'),end:v('end')||v('start'),kind,count,people,locations:locationList(v('otherCity')),tags,note,missing,extra})
 if(!editing.id){feedMode='list';f=initial();page='feed';back=null;goTop()}
 const id=editing.id||newRecordId||newId()
 mutate(id,{...r,id})
}



let camera=null,focusId='',pointers=new Map(),moved=false
function hintPlaces(){
 const list=locationList($('#otherCity').value)
 $('#placeHint').textContent=!readyGeo.has('places')?'':list.map(p=>mapped(p.region)?(pointName(p)===p.region?'点亮 '+p.region:pointName(p)+' → '+p.region):p.name+' · 仅保存地点').join('　')
 sheet.querySelectorAll('[data-a=placePick]').forEach(b=>b.classList.toggle('on',list.some(p=>p.name===b.dataset.v)))
}
function geoBase(){return wideMap?{x:0,y:-14,w:365,h:202}:{x:104.5,y:-29,w:67,h:54}}
function cam(){return camera||geoBase()}
const vb=c=>[c.x-c.w/2,c.y-c.h/2,c.w,c.h].map(v=>v*80).join(' ')
const mapRows=()=>matched().reverse().slice(0,frame??Infinity).reverse()
const paths=(layer,current,mode)=>Object.entries(layer).map(([s,d])=>{
 const active=current.has(s),selected=selectedPlace===s
 return `<path d="${d}" data-zone="${esc(s)}" ${active?`data-a="place" data-v="${esc(s)}"`:''} fill-rule="evenodd" fill="${selected?'#05533d':active?'#18a879':'#d9e4dc'}" stroke="${selected?'#05533d':active?'#119269':'#fff'}" stroke-width="${active?.65:mode==='cn'&&wideMap?.15:.5}" vector-effect="non-scaling-stroke"/>`
}).join('')
function marker(){
 const r=get(focusId)
 if(!r||!selectedPlace)return ''
 const pts=r.locations.filter(p=>p.region===selectedPlace&&pin(p))
 return pts.map(p=>{
  const [x,y]=pin(p),u=cam().w*80/360
  return `<g data-a="event" data-v="${esc(r.id)}" transform="translate(${80*x},${-80*y}) scale(${u})"><circle r="11" fill="#f9be51" opacity=".42"/><circle r="5" fill="#ffae34" stroke="white" stroke-width="2"/></g>`
 }).join('')
}
function regionList(rows){
 const cities=rank(rows,r=>r.cities)
 const zoneRows=rows.filter(r=>r.cities.includes(selectedPlace))
 if(selectedPlace){
  const top=zoneRows.filter(r=>r.id===focusId),other=zoneRows.filter(r=>r.id!==focusId)
  const focused=top[0]?.locations.find(p=>p.region===selectedPlace)
  return `<div class="zoneInfo"><h3>${esc(selectedPlace)} · ${zoneRows.length} 场${btn('recenter','全部地点','textbtn')}</h3>${focused?`<p class="muted">${esc(pointName(focused))} · ${pin(focused)?'圆点表示地名中心，非具体地址':'仅定位到该区域'}</p>`:''}${[...top,...other].map(r=>`<div class="mapitem ${r.id===focusId?'selected':''}">${btn('locate',`<b>${esc(r.locations.map(pointName).join(' · '))}</b><span>${timeString(r,true)}　${esc(persons(r))}</span>`,'maplabel',JSON.stringify([r.id,selectedPlace]))}${iBtn('event','chevron-right','记录详情',r.id)}</div>`).join('')}</div>`
 }
 const items=cities.filter(([k])=>mapped(k)&&(wideMap||!lookup(geo.world,k)))
 const deferred=cities.filter(([k])=>!mapped(k))
 return `<div class="zoneInfo"><h3>地点 <span>${items.length} 处</span></h3>${items.map(([k,n])=>btn(mapped(k)?'place':'drill',`<span>${esc(k)}${mapped(k)?'':' · 未定位'}</span><b>${n} 场 ${icon('chevron-right',15)}</b>`,'line',mapped(k)?k:JSON.stringify({cities:k}))).join('')||'<p class="muted">这组记录暂无对应地点</p>'}${deferred.map(([k,n])=>btn('drill','仅记录 · '+esc(k)+'　'+n+' 场','line',JSON.stringify({cities:k}))).join('')}</div>`
}
function mapPage(rows){
 if(!rows.length)return empty()
 const sample=mapRows(),current=new Set(sample.flatMap(r=>r.cities))
 const num=sample.length
 return `<div class="two maplay"><div class="panel mapblock"><div class="mapbar"><div class="switch">${btn('wide','中国',!wideMap?'active':'','cn')}${btn('wide','世界',wideMap?'active':'','world')}</div>${btn('recenter',icon('rotate-ccw',16)+' 复位','textbtn')}</div>
 <div class="viewport"><svg id="geomap" role="img" aria-label="聚齐过的地区" viewBox="${vb(cam())}">${wideMap?paths(geo.world,current,'world'):''}${paths(geo.cn,current,'cn')}<g id="pins">${marker()}</g></svg><div class="zoom">${btn('zoom','＋','',1.6,'放大')}${btn('zoom','−','',.625,'缩小')}</div></div>
 <div class="maphelp">${selectedPlace?esc(selectedPlace)+(focusId?' · '+timeString(get(focusId),true):' · 点击下方记录定位'):'点色块查看聚会，双指缩放'}</div><div class="player" ${selectedPlace?'hidden':''}>${iBtn('playmap',timer?'pause':'play',timer?'暂停':'按时间播放')}<input id="frame" type="range" min="1" max="${rows.length}" value="${num}" aria-label="时间进度"><small id="asof">${sample[0]?.start.replaceAll('-','.')||''}</small></div></div><div class="panel" id="zones">${regionList(sample)}</div></div><p class="footnote">国内按市级区域，境外按国家。仅选中记录时显示地名中心。大区或未识别地点保留在列表。边界为简化示意，仅用于个人统计。</p>`
}
function updateMap(){
 const rows=mapRows(),active=new Set(rows.flatMap(r=>r.cities))
 selectedPlace='';focusId=''
 for(const p of document.querySelectorAll('[data-zone]')){
  const k=p.dataset.zone,yes=active.has(k)
  if(yes){p.dataset.a='place';p.dataset.v=k}else delete p.dataset.a
  p.setAttribute('fill',yes?'#18a879':'#d9e4dc')
  p.setAttribute('stroke',yes?'#119269':'#fff')
 }
 $('#pins').innerHTML=''
 $('.maphelp').textContent='点色块查看聚会，双指缩放'
 $('#zones').innerHTML=regionList(rows)
 $('.player').hidden=false
 $('#asof').textContent=rows[0]?.start.replaceAll('-','.')||''
 $('#frame').value=rows.length
 $('.player button').innerHTML=icon(timer?'pause':'play',21)
}
function applyCam(){const g=$('#geomap');if(g){g.setAttribute('viewBox',vb(cam()));$('#pins').innerHTML=marker()}}
function zoom(z,anchor){
 const c=cam(),base=geoBase(),width=Math.min(base.w,Math.max(.24,c.w/z))
 const ratio=width/c.w
 camera=width===base.w?null:{w:width,h:base.h*width/base.w,x:c.x+(anchor?(anchor.x/80-c.x)*(1-ratio):0),y:c.y+(anchor?(anchor.y/80-c.y)*(1-ratio):0)}
 applyCam()
}
function focusArea(key,id=''){
 if(!mapped(key))return
 clearInterval(timer);timer=null;selectedPlace=key;focusId=id;camera=null
 if(lookup(geo.world,key))wideMap=true
 else if(wideMap)wideMap=false
 drawMap()
 const area=[...document.querySelectorAll('[data-zone]')].find(p=>p.dataset.zone===key)
 if(!area)return
 let box=area.getBBox()
 const base=geoBase()
 const place=get(id)?.locations.find(p=>p.region===key)
 const xy=place&&pin(place)
 if(wideMap){
  // A country may also contain very distant islands. Fit the main connected
  // component and nearby islands, or the component containing the chosen city.
  const bounds=area.getAttribute('d').split('M').filter(Boolean).map(d=>{
   const parts=d.match(/-?\d+/g).map(Number)
   let a=0,b=0,l=Infinity,r=-Infinity,t=Infinity,u=-Infinity
   for(let i=0;i<parts.length;i+=2){
    a+=parts[i];b+=parts[i+1];l=Math.min(l,a);r=Math.max(r,a);t=Math.min(t,b);u=Math.max(u,b)
   }
   return {l,r,t,u,area:(r-l)*(u-t)}
  }).sort((a,b)=>b.area-a.area)
  const main=(xy&&bounds.find(m=>m.l<=xy[0]*80&&m.r>=xy[0]*80&&m.t<=-xy[1]*80&&m.u>=-xy[1]*80))||bounds[0]
  if(main){
   const margin=Math.max(12,.21*Math.max(main.r-main.l,main.u-main.t))
   const local=bounds.filter(m=>m.l<=main.r+margin&&m.r>=main.l-margin&&m.t<=main.u+margin&&m.u>=main.t-margin)
   const x=Math.min(...local.map(m=>m.l)),y=Math.min(...local.map(m=>m.t))
   box={x,y,width:Math.max(...local.map(m=>m.r))-x,height:Math.max(...local.map(m=>m.u))-y}
  }
 }
 let w=Math.max(.6,(wideMap?1.26:1.55)*Math.max(box.width/80,box.height/80*base.w/base.h))
 let cx=(box.x+box.width/2)/80,cy=(box.y+box.height/2)/80
 if(xy&&w>140){w=53;cx=xy[0];cy=-xy[1]}
 camera={x:cx,y:cy,w:Math.min(w,base.w),h:Math.min(w,base.w)*base.h/base.w}
 applyCam()
 const wrap=$('#content')
 wrap.style.minHeight=Math.max(300,innerHeight-parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--header'))-104)+'px'
 $('.mapblock').scrollIntoView({block:'start'})
}
function mapFromEvent(v){
 const [id,k]=JSON.parse(v)
 if(page!=='map'||!mapRows().some(r=>r.id===id)){
  mapBack={page,f:clone(f),id,pos:window.scrollY,back}
  page='map';f=initial();back=null;resetFrame();close();render()
 }else close()
 if(!readyGeo.has('map')){pendingFocus=[k,id];return}
 focusArea(k,id)
}
let mapBack=null
function mid(state){
 const [a,b]=[...state.values()]
 return b?{x:(a.x+b.x)/2,y:(a.y+b.y)/2,d:Math.hypot(a.x-b.x,a.y-b.y)}:{...a,d:0}
}
document.addEventListener('pointerdown',e=>{
 const svg=e.target.closest('#geomap');if(!svg)return
 if(!pointers.size)moved=false
 e.target.setPointerCapture?.(e.pointerId)
 pointers.set(e.pointerId,{x:e.clientX,y:e.clientY})
})
document.addEventListener('pointermove',e=>{
 const svg=$('#geomap')
 if(!svg||!pointers.has(e.pointerId))return
 const a=mid(pointers)
 const q={x:e.clientX,y:e.clientY}
 if(!moved&&pointers.size===1&&Math.hypot(a.x-q.x,a.y-q.y)<4)return
 moved=true;pointers.set(e.pointerId,q)
 const b=mid(pointers),t=svg.getScreenCTM()
 if(b.d&&a.d)zoom(b.d/a.d,new DOMPoint(b.x,b.y).matrixTransform(t.inverse()))
 const c=cam()
 if(c.w<geoBase().w){camera={...c,x:c.x-(b.x-a.x)/t.a/80,y:c.y-(b.y-a.y)/t.d/80};applyCam()}
})
for(const type of ['pointerup','pointercancel'])document.addEventListener(type,e=>pointers.delete(e.pointerId))
document.addEventListener('click',e=>{if(moved&&e.target.closest('#geomap')){e.stopImmediatePropagation();moved=false}},true)
document.addEventListener('wheel',e=>{
 const svg=e.target.closest('#geomap');if(!svg||!e.ctrlKey)return
 e.preventDefault();zoom(Math.exp(-e.deltaY*.01),new DOMPoint(e.clientX,e.clientY).matrixTransform(svg.getScreenCTM().inverse()))
},{passive:false})



// Large archives send three cover IDs per event. Resolve the rest only for
// visible wall rows or for the event the user has opened.
const albumLength=r=>r?.photoCount??r?.photos?.length??0
const partialAlbum=r=>albumLength(r)>(r?.photos?.length||0)
const albumRequests=new Map()
let batchTimer=0
function fillAlbum(id){
 const row=get(id)
 if(!row)return Promise.reject(Error('聚会已移除'))
 if(!partialAlbum(row))return Promise.resolve(row)
 if(albumRequests.has(id))return albumRequests.get(id).promise
 let resolve,reject
 const promise=new Promise((yes,no)=>{resolve=yes;reject=no})
 albumRequests.set(id,{id,version:snap.versions[id],promise,resolve,reject,queued:true})
 if(!batchTimer)batchTimer=setTimeout(fetchAlbums,18)
 return promise
}
async function fetchAlbums(){
 batchTimer=0
 const jobs=[...albumRequests.values()].filter(x=>x.queued).slice(0,24)
 for(const job of jobs)job.queued=false
 if([...albumRequests.values()].some(x=>x.queued))batchTimer=setTimeout(fetchAlbums,25)
 if(!jobs.length)return
 try{
  const issuedFor=ticket
  const {albums,photoProofs}=await call('/media-index',{events:jobs.map(({id,version})=>({id,version}))})
  for(const job of jobs){
   const {id,version}=job
   const row=get(id),source=snap.records.find(r=>r.id===id)
   const list=albums?.[id]
   if(!row||!source||snap.versions[id]!==version||!Array.isArray(list)||list.length!==albumLength(row)||list.length>60||
      !list.every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x))||!row.photos.every((x,i)=>list[i]===x)){
    job.reject(Error('照片已变化，请同步后重试'));continue
   }
   if(ticket===issuedFor&&photoProofs){
    snap.photoProofs??={}
    for(const key of list)if(photoProofs[key])snap.photoProofs[key]=photoProofs[key]
   }
   row.photos=list.slice();source.photos=list.slice()
   delete row.photoCount;delete source.photoCount
   for(const item of gallery)if(item.id===id)item.hash=list[item.i]
   job.resolve(row)
  }
 }catch{for(const job of jobs)job.reject(Error('照片列表加载失败，请重试'))}
 finally{for(const job of jobs)albumRequests.delete(job.id)}
}
function openAlbum(r){
 modal(titleOf(r),'<div class="blank" id="album-wait">正在加载…</div>')
 const loading=$('#album-wait')
 fillAlbum(r.id).then(item=>{if(loading.isConnected)detail(item)})
  .catch(e=>{if(loading.isConnected){close();toast(e.message)}})
}


// Only for JPEGs just produced from the already oriented canvas pixels.
// WebKit can create fresh Exif and Photoshop headers even for a blank canvas.
// Keep the color profile and all JPEG coding segments. Never scan image data
// for marker bytes or recompress the pixels.
function cleanCanvasJpeg(encoded){
 const data=atob(encoded)
 const byte=i=>data.charCodeAt(i)
 const invalid=()=>{throw Error('无法解析压缩后的 JPEG')}
 if(byte(0)!==0xff||byte(1)!==0xd8||byte(data.length-2)!==0xff||byte(data.length-1)!==0xd9)invalid()
 const keep=[]
 let pos=2,start=0
 while(pos+4<=data.length){
  const markerStart=pos
  if(byte(pos)!==0xff)invalid()
  while(byte(pos)===0xff)pos++
  const code=byte(pos++)
  if(pos+2>data.length||code<0xc0||code===0xd8||code===0xd9)invalid()
  const length=byte(pos)*256+byte(pos+1)
  if(length<2||pos+length>data.length-2)invalid()
  if(code===0xda){
   if(!keep.length)return encoded
   keep.push(data.slice(start))
   return btoa(keep.join(''))
  }
  pos+=length
  // APP1 (Exif/XMP), APP13 (IPTC), COM (free text).
  if(code===0xe1||code===0xed||code===0xfe){
   keep.push(data.slice(start,markerStart))
   start=pos
  }
 }
 invalid()
}


const remotePhotos=syncService
const fullCache=new Map(),thumbCache=new Map(),linkQueue=[],downloads=[]
let workingPhoto=false,viewer=null,transfers=0,linkTimer=0
const jpeg=s=>typeof s==='string'&&s.length<=450000&&/^\/9j\/[A-Za-z0-9+/]+=*$/.test(s)
function requestLink(id,small){
 if(snap.storage!=='cos-direct')return Promise.resolve(null)
 return new Promise(resolve=>{
  linkQueue.push({id,small,resolve})
  if(!linkTimer)linkTimer=setTimeout(flushLinks,24)
 })
}
function flushLinks(){
 linkTimer=0
 const jobs=linkQueue.splice(0)
 for(const small of [true,false]){
  const list=jobs.filter(x=>x.small===small)
  while(list.length){
   const group=list.splice(0,30)
   const ids=group.map(x=>x.id),proofs=ids.map(id=>snap.photoProofs?.[id])
   call('/media-links',{ids,small,...(proofs.every(Boolean)?{proofs}:{})}).then(({urls})=>{
    for(const job of group)job.resolve(urls?.[job.id]||null)
   }).catch(()=>group.forEach(job=>job.resolve(null)))
  }
 }
}
function download(fn){
 return new Promise((resolve,reject)=>{
  downloads.push({fn,resolve,reject})
  drain()
 })
}
function drain(){
 while(transfers<4&&downloads.length){
  const {fn,resolve,reject}=downloads.shift()
  transfers++
  Promise.resolve().then(fn).then(resolve,reject).finally(()=>{transfers--;drain()})
 }
}
async function directImage(url,id,small){
 const u=new URL(url)
 if(u.protocol!=='https:'||!u.hostname.endsWith('.myqcloud.com')||u.pathname!=='/juqi/'+(small?'thumbs':'media')+'/'+id+'.jpg')throw Error()
 const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),9000)
 try{
  const r=await fetch(u,{credentials:'omit',referrerPolicy:'no-referrer',signal:ctl.signal,cache:'no-store',redirect:'error'})
  if(!r.ok)throw Error()
  const data=new Uint8Array(await r.arrayBuffer())
  if(!data.length||data.length>(small?16384:327680))throw Error()
  if(!small){
   const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),n=>n.toString(16).padStart(2,'0')).join('')
   if(id!==hash)throw Error()
  }
  let raw=''
  for(let i=0;i<data.length;i+=16000)raw+=String.fromCharCode(...data.subarray(i,i+16000))
  const value=btoa(raw)
  if(!jpeg(value))throw Error()
  return value
 }finally{clearTimeout(timer)}
}
function loadPicture(id,thumb,forViewer=false){
 const cache=thumb?thumbCache:fullCache
 const old=cache.get(id)
 if(old){cache.delete(id);cache.set(id,old);return old}
 const item=requestLink(id,thumb).then(url=>download(async()=>{
  if(!ticket||leaving)throw Error()
  if(thumb&&!forViewer&&!document.querySelector('img[data-thumb="'+id+'"]'))throw Error()
  let b64
  if(url)try{b64=await directImage(url,id,thumb)}catch{}
  if(!b64)b64=await remotePhotos.photo(id,thumb)
  if(!jpeg(b64)||leaving)throw Error('照片不可用')
  return 'data:image/jpeg;base64,'+b64
 })).catch(e=>{if(cache.get(id)===item)cache.delete(id);throw e})
 cache.set(id,item)
 if(cache.size>(thumb?180:7))cache.delete(cache.keys().next().value)
 return item
}
function pruneImages(records){
 const ids=new Set(records.flatMap(r=>r.photos||[]))
 for(const cache of [thumbCache,fullCache])for(const id of cache.keys())if(!ids.has(id))cache.delete(id)
}
function movePhoto(offset){
 if(!viewer)return
 if(viewer.wallIndex!=null){
  const p=(viewer.wallIndex+offset+gallery.length)%gallery.length
  const item=gallery[p]
  if(item)openPhoto(item.id,item.i,p)
 }else openPhoto(viewer.id,viewer.i+offset)
}
let openRequest=0
async function openPhoto(id,pos,wallIndex=null){
 const request=++openRequest
 let r=get(id)
 if(partialAlbum(r)){
  try{r=await fillAlbum(id)}catch(e){toast(e.message);return}
  if(request!==openRequest||(!sheet.hidden&&wallIndex!=null)||!ticket||wallIndex!=null&&(page!=='feed'||feedMode!=='photos'||gallery[wallIndex]?.id!==id))return
 }
 const n=r?.photos?.length
 if(!n)return
 const i=(pos+n)%n,hash=r.photos[i],wallMode=wallIndex!=null
 const total=wallMode?gallery.length:n,at=wallMode?wallIndex:i
 const box=$('#photoViewer')
 const here=viewer={id,i,wallIndex}
 box.innerHTML=`<div class="viewTop">${iBtn('exitphoto','x','返回')}<b>${at+1} / ${total}</b>${iBtn('unlink','trash-2','移除照片')}</div>
  <div class="stage"><img alt=""><span>正在打开…</span></div>
  <div class="wall-caption"><b>${esc(timeString(r,true))}　${esc(placeTitle(r))}</b>${r.note?`<small>${esc(r.note)}</small>`:''}
   ${btn('photoRecord','查看本次聚齐 '+icon('chevron-right',15),'to-record',id)}</div>
  <div class="viewBottom">${total>1?iBtn('prevphoto','chevron-left','上一张'):''}<a hidden download="${esc(r.start)}-${i+1}.jpg" class="save-image" aria-label="保存照片">${icon('download',19)}保存</a>${total>1?iBtn('nextphoto','chevron-right','下一张'):''}</div>`
 box.hidden=false;document.body.classList.add('locked');app.inert=true
 const img=box.querySelector('img'),msg=box.querySelector('.stage span'),save=box.querySelector('a')
 const preview=thumbCache.get(hash)||loadPicture(hash,true,true)
 let shown=false
 preview.then(url=>{
  if(viewer!==here||shown||msg.classList.contains('picture-retry'))return
  img.src=url;img.classList.add('previewing')
  msg.classList.add('picture-progress')
 }).catch(()=>{})
 try{
  const data=await loadPicture(hash,false)
  if(viewer!==here)return
  const full=new Image()
  full.src=data
  await full.decode()
  if(viewer!==here)return
  shown=true
  img.src=data;img.classList.remove('previewing');msg.hidden=true;save.href=data;save.hidden=false
 }catch{
  if(viewer!==here)return
  msg.classList.remove('picture-progress')
  msg.classList.add('picture-retry')
  msg.textContent='大图未能加载，点此重试'
  msg.onclick=()=>openPhoto(id,i,wallIndex)
 }
}

const drafts=new Map()
let expireTimer=0
const waitingFor=id=>[...drafts.values()].filter(d=>d.id===id)
const digestPhoto=async image=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',Uint8Array.from(atob(image),c=>c.charCodeAt(0)))),x=>x.toString(16).padStart(2,'0')).join('')
async function removeDraft(d){
 drafts.delete(d.operation)
 if(!d.picture){
  try{await pendingTx('readwrite',s=>s.delete(d.operation))}
  catch{toast('本机暂存清理失败，下次打开时将重新核对')}
 }
}
function showDrafts(){
 const root=$('#photo-queue')
 if(!root)return
 clearTimeout(expireTimer)
 root.replaceChildren()
 const grouped=[...new Set([...drafts.values()].map(d=>d.id))]
 root.hidden=workingPhoto||grouped.length===0
 const status=$('#picstatus')
 if(!workingPhoto&&status?.dataset.queue)status.replaceChildren()
 for(const id of grouped){
  const row=get(id),list=waitingFor(id)
  const box=document.createElement('div')
  box.className='resume-photos'
  const title=document.createElement('span')
  title.textContent=row?row.start.replaceAll('-','.')+' '+titleOf(row)+' · '+list.length+' 张待上传':'聚会已移除 · '+list.length+' 张未上传'
  box.append(title)
  const buttons=detailMode=>{
   const target=document.createElement('span')
   if(row)target.innerHTML=btn('continuePhotos',detailMode?'继续上传 '+list.length+' 张':'继续上传','textbtn',id)
   target.insertAdjacentHTML('beforeend',btn('cancelPhotos','取消','textbtn',id))
   return target
  }
  box.append(buttons(false))
  root.append(box)
  if(!workingPhoto&&status?.dataset.event===id){
   status.dataset.queue='1'
   status.replaceChildren(buttons(true))
   if(list.some(d=>d.picture))status.append('仅在本页保留，请勿刷新')
  }
 }
 if(drafts.size){
  const oldest=Math.min(...[...drafts.values()].map(d=>d.created))
  expireTimer=setTimeout(()=>void reconcileDrafts(),Math.max(1000,oldest+dayMs-Date.now()+10))
 }
}
async function reconcileDrafts(){
 if(workingPhoto||leaving||!ticket)return
 for(const d of [...drafts.values()]){
  if(d.created<=Date.now()-dayMs||!get(d.id)||get(d.id)?.photos?.includes(d.hash))await removeDraft(d)
 }
 showDrafts()
}
async function initDrafts(){
 const list=await initialDraftList
 if(leaving||!ticket)return
 for(const item of list)if(!drafts.has(item.operation))drafts.set(item.operation,item)
 await reconcileDrafts()
}
async function cancelPhotos(id){
 const list=waitingFor(id)
 if(!list.length||workingPhoto||busy||!confirm('取消这 '+list.length+' 张待上传照片？已上传的照片会保留。'))return
 workingPhoto=true
 try{for(const item of list)await removeDraft(item)}
 finally{workingPhoto=false;showDrafts()}
}
function pictureStatus(text){
 const node=$('#picstatus')
 if(node)node.textContent=text
}
async function prepareUpload(id,files){
 const batch=[]
 let invalid=0,existing=0
 for(let i=0;i<files.length;i++){
  if(leaving||!ticket)break
  pictureStatus('正在处理 '+(i+1)+' / '+files.length)
  let picture
  try{picture=await resizePhoto(files[i])}catch{invalid++;continue}
  const hash=await digestPhoto(picture.image)
  if(get(id)?.photos?.includes(hash)||waitingFor(id).some(d=>d.hash===hash)){existing++;continue}
  if(leaving||!ticket)break
  const entry={id,hash,created:Date.now(),operation:crypto.randomUUID(),startedRevision:snap.revision}
  try{await pendingTx('readwrite',s=>s.put({...entry,picture}))}catch{entry.picture=picture}
  if(leaving||!ticket){await removeDraft(entry);break}
  batch.push(entry);drafts.set(entry.operation,entry)
 }
 return {batch,invalid,existing}
}
async function uploadBatch(id,files=null){
 if(busy||workingPhoto)return toast('正在同步，请稍候')
 const record=get(id)
 if(!record)return toast('这场聚会已被删除，已停止上传')
 if(files&&albumLength(record)+files.length>60)return toast('每场最多 60 张照片，请少选几张')
 if(files&&waitingFor(id).length)return toast('请先继续或取消待上传的照片')
 workingPhoto=true
 let done=0,invalid=0,existing=0
 try{
  let batch
  if(files)({batch,invalid,existing}=await prepareUpload(id,files))
  else batch=waitingFor(id)
  for(const item of batch){
   if(leaving||!ticket)return
   if(item.created<=Date.now()-dayMs){await removeDraft(item);continue}
   const current=get(id)
   if(!current)throw Error('这场聚会已被删除，已停止上传')
   if(!current.photos.includes(item.hash)){
    const stored=item.picture?item:await pendingTx('readonly',s=>s.get(item.operation))
    if(!stored){await removeDraft(item);continue}
    const {image,thumb}=stored.picture
    if(!jpeg(image)||!jpeg(thumb)||await digestPhoto(image)!==item.hash)throw Error('暂存照片校验失败，请取消后重新选择')
    if(!ticket||leaving)return
    if(document.hidden)throw Error('已暂停，请回到页面继续上传')
    pictureStatus('正在上传 '+(done+1)+' / '+batch.length)
    retryNotice=()=>pictureStatus('网络波动，正在重试')
    try{await remotePhotos.appendPhoto(id,item.hash,{image,thumb},item.operation,item.startedRevision)}
    catch(e){if(e.removed)await removeDraft(item);throw e}
    finally{retryNotice=null}
   }
   await removeDraft(item)
   done++
   redrawAtAnchor()
   if(get(id))detail(get(id))
  }
  if(!batch.length&&get(id))detail(get(id))
  if(invalid)toast('已处理 '+(done+existing)+' 张，'+invalid+' 张无法读取，请重新选择')
  else toast('已处理 '+(done+existing)+' 张，相同照片只保留一份')
 }catch(e){
  redrawAtAnchor()
  if(get(id))detail(get(id));else close()
  const volatile=waitingFor(id).some(d=>d.picture)
  toast('已完成 '+done+' 张。'+e.message+(invalid?' 另有 '+invalid+' 张无法读取。':'')+(volatile?' 暂存仅在本页有效。':''))
 }finally{workingPhoto=false;await reconcileDrafts()}
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void reconcileDrafts()})

async function resizePhoto(file){
 const url=URL.createObjectURL(file),img=new Image()
 try{
  img.src=url;await img.decode()
  if(!img.naturalWidth||!img.naturalHeight)throw Error()
  function encode(edge,limit,quality){
   const canvas=document.createElement('canvas')
   for(let i=0;i<12;i++){
    const ratio=Math.min(1,edge/Math.max(img.naturalWidth,img.naturalHeight))
    canvas.width=Math.max(1,Math.round(img.naturalWidth*ratio));canvas.height=Math.max(1,Math.round(img.naturalHeight*ratio))
    const c=canvas.getContext('2d',{alpha:false})
    c.fillStyle='#fff';c.fillRect(0,0,canvas.width,canvas.height);c.drawImage(img,0,0,canvas.width,canvas.height)
    const encoded=canvas.toDataURL('image/jpeg',quality).split(',')[1]
    if(encoded&&encoded.length*.75<=limit)return cleanCanvasJpeg(encoded)
    edge*=.88;quality=Math.max(.54,quality-.045)
   }
   throw Error()
  }
  return {image:encode(1600,320*1024,.84),thumb:encode(240,16*1024,.74)}
 }catch{throw Error('这张照片无法读取，请换用 JPEG、PNG 或 WebP')}
 finally{URL.revokeObjectURL(url)}
}
function photoMarkup(r,full,print=false){
 const images=r.photos||[]
 return images.slice(0,full?images.length:3).map((id,i)=>{
  const src=''
  const n=!full&&i===2&&albumLength(r)>3?`<span>+${albumLength(r)-3}</span>`:''
  const pic=`<img ${src} alt="" data-thumb="${id}">${n}`
  return print?`<span class="pic">${pic}</span>`:btn('lightbox',pic,'pic',r.id+'|'+i,'查看第 '+(i+1)+' 张照片')
 }).join('')
}
function photoStrip(r,print){return `<div class="strip">${photoMarkup(r,false,print)}</div>`}
function album(r){
 
 return `<section class="album"><div><b>照片${r.photos?.length?' · '+r.photos.length:''}</b>${btn('attach',icon('plus',15)+'贴照片','textbtn',r.id)}</div><div class="tiles">${photoMarkup(r,true)}</div><small id="picstatus" data-event="${esc(r.id)}">${r.photos?.length?'':'可多选，先压缩再保存。'}</small></section>`
}
async function fillThumb(img){
 try{
  if(!img.dataset.thumb&&img.dataset.parent){
   const item=await fillAlbum(img.dataset.parent)
   if(!img.isConnected)return
   img.dataset.thumb=item.photos[+img.dataset.offset]
  }
  if(img.isConnected)img.src=await loadPicture(img.dataset.thumb,true)
 }
 catch{img.alt='加载失败';img.classList.add('load-failed')}
}
const lazyThumb='IntersectionObserver' in window?new IntersectionObserver(entries=>{
 for(const e of entries)if(e.isIntersecting){lazyThumb.unobserve(e.target);fillThumb(e.target)}
},{rootMargin:'120px'}):null
new MutationObserver(changes=>{
 for(const c of changes)for(const node of c.addedNodes)if(node.querySelectorAll)for(const img of node.querySelectorAll('img[data-thumb]')){
  if(lazyThumb)lazyThumb.observe(img);else fillThumb(img)
 }
 if(lazyThumb)for(const c of changes)for(const node of c.removedNodes)if(node.querySelectorAll)for(const img of node.querySelectorAll('img[data-thumb]'))lazyThumb.unobserve(img)
}).observe(document.body,{subtree:true,childList:true})
function pickPhotos(id){
 if(busy||workingPhoto)return toast('正在同步，请稍候')
 const picker=document.createElement('input')
 picker.type='file';picker.multiple=true;picker.accept='image/*';picker.hidden=true
 document.body.append(picker)
 picker.oncancel=()=>picker.remove()
 picker.onchange=async()=>{
  const files=Array.from(picker.files);picker.remove()
  if(!files.length)return
  await uploadBatch(id,files)
 }
 picker.click()
}
function exitPhoto(){
 openRequest++
 const box=$('#photoViewer');box.hidden=true;box.innerHTML='';viewer=null
 if(sheet.hidden){app.inert=false;document.body.classList.remove('locked')}
}
function setupPhotos(){
 document.body.insertAdjacentHTML('beforeend','<div id="photoViewer" role="dialog" aria-label="照片" hidden></div>')
 const box=$('#photoViewer')
 let start
 box.addEventListener('touchstart',e=>{start=e.touches.length===1?e.touches[0]:null},{passive:true})
 box.addEventListener('touchend',e=>{
  if(!start||!viewer)return
  const dx=e.changedTouches[0].clientX-start.clientX,dy=e.changedTouches[0].clientY-start.clientY
  if(Math.abs(dx)>45&&Math.abs(dx)>Math.abs(dy)*1.5)movePhoto(dx>0?-1:1)
  start=null
 },{passive:true})
 document.addEventListener('keydown',e=>{
  if(!viewer)return
  if(e.key==='Escape'){e.stopImmediatePropagation();exitPhoto()}
  else if(e.key==='ArrowLeft'||e.key==='ArrowRight')movePhoto(e.key==='ArrowLeft'?-1:1)
 },true)
}
function photoActions(k,v){
 if(k==='attach')pickPhotos(v)
 if(k==='continuePhotos'&&!workingPhoto&&!busy){
  const r=get(v)
  if(!r)return toast('这场聚会已被删除，已停止上传')
  if(!partialAlbum(r))detail(r)
  void uploadBatch(v)
 }
 if(k==='cancelPhotos')void cancelPhotos(v)
 if(k==='lightbox'){const [id,i]=v.split('|');openPhoto(id,+i)}
 if(k==='exitphoto')exitPhoto()
 if(viewer&&(k==='prevphoto'||k==='nextphoto'))movePhoto(k==='prevphoto'?-1:1)
 if(k==='unlink'&&viewer){
  const {id,i}=viewer
  if(!confirm('从这场聚会移除这张照片？修改历史中仍可能保留副本。'))return
  const r=get(id);exitPhoto()
  mutate(id,{...r,photos:r.photos.filter((_,j)=>i!==j)})
 }
}
setupPhotos()


let feedMode='list',gallery=[],albumMonths=[],wallLayout=null,wallFrame=0,wallWidth=0
function viewSwitch(){
 const label=(value,text)=>`<button data-a="feedMode" data-v="${value}" aria-pressed="${feedMode===value}" class="${feedMode===value?'active':''}">${text}</button>`
 return `<div class="wall-nav"><div class="switch">${label('list','列表')}${label('photos','照片')}</div><div id="wall-tools"></div></div>`
}
function wall(rows){
 const selected=rows.concat(all.filter(r=>r.kind==='history'&&(!f.only||f.only.includes(r.id))&&matches(r,f))).sort(newest)
 gallery=[]
 albumMonths=[]
 for(const r of selected){
  if(!r.photos?.length)continue
  const month=r.start.slice(0,7)
  if(albumMonths.at(-1)?.key!==month)albumMonths.push({key:month,start:gallery.length,n:0})
  for(let i=0;i<albumLength(r);i++)gallery.push({id:r.id,hash:r.photos[i],i})
  albumMonths.at(-1).n+=albumLength(r)
 }
 wallLayout=null
 requestAnimationFrame(initialWall)
 if(!gallery.length)return `<div class="blank">${icon('image',28)}<strong>暂无照片</strong></div>`
 return `<div id="wall"></div><div class="wall-jump" hidden><output hidden></output><input aria-label="快速跳转月份" type="range" min="0" step="1" max="${albumMonths.length-1}" value="0"></div>`
}
function initialWall(){
 const tools=$('#wall-tools')
 if(!tools||feedMode!=='photos')return
 tools.innerHTML=gallery.length?`<span>${gallery.length} 张</span>${albumMonths.length>1?`<select aria-label="跳转月份" id="wall-month">${albumMonths.map(({key},i)=>`<option value="${i}">${key.replace('-','.')}</option>`).join('')}</select>`:''}`:''
 const target=$('#wall')
 if(!target)return
 layoutWall(target)
 paintWall()
}
function layoutWall(target){
 wallWidth=target.clientWidth
 const cols=innerWidth<=760?3:Math.max(4,Math.min(8,Math.floor(wallWidth/145)))
 const gap=3,size=(wallWidth+gap)/cols-gap,step=size+gap
 let y=0
 for(const m of albumMonths){
  m.y=y
  y+=44+Math.ceil(m.n/cols)*step
 }
 target.style.height=y+'px'
 wallLayout={cols,size,step,height:y}
 const jump=$('.wall-jump')
 jump.hidden=albumMonths.length<2||y<innerHeight*1.6
 target.replaceChildren()
}
function paintWall(){
 const target=$('#wall')
 if(!target||!target.isConnected||!wallLayout)return
 if(target.clientWidth!==wallWidth)layoutWall(target)
 const {cols,size,step}=wallLayout
 const scroll=-target.getBoundingClientRect().top
 const yMin=scroll-step,yMax=scroll+innerHeight+step*1.5
 const keep=new Set()
 let current=0
 function box(key,text,left,top,width,height){
  keep.add(key)
  if(target.querySelector('[data-slot="'+key+'"]'))return
  target.insertAdjacentHTML('beforeend',text)
  Object.assign(target.lastElementChild.style,{left:left+'px',top:top+'px',width:width+'px',height:height+'px'})
  target.lastElementChild.dataset.slot=key
 }
 for(const [i,m] of albumMonths.entries()){
  if(m.y<=scroll+86)current=i
  if(m.y>yMax)break
  if(m.y+44>yMin)box('m'+i,`<h3>${m.key.slice(0,4)} 年 ${+m.key.slice(5)} 月 <span>${m.n} 张</span></h3>`,0,m.y,wallWidth,44)
  const first=Math.max(0,Math.floor((yMin-m.y-44)/step)*cols)
  const end=Math.min(m.n,Math.ceil((yMax-m.y-44)/step)*cols)
  for(let q=first;q<end;q++){
   const pos=m.start+q,image=gallery[pos]
   const r=get(image.id)
   box('i'+pos,`<button class="wall-photo" data-a="wallPhoto" data-v="${pos}" aria-label="${esc(r.start+' '+titleOf(r)+' 第 '+(image.i+1)+' 张')}"><img alt="" data-thumb="${image.hash||''}" data-parent="${image.id}" data-offset="${image.i}"></button>`,(q%cols)*step,m.y+44+Math.floor(q/cols)*step,size,size)
  }
 }
 for(const child of Array.from(target.children))if(!keep.has(child.dataset.slot))child.remove()
 const select=$('#wall-month')
 const range=$('.wall-jump input')
 if(select&&document.activeElement!==select)select.value=String(current)
 if(range&&document.activeElement!==range)range.value=String(current)
}
function updateWall(){
 if(wallFrame||!$('#wall'))return
 wallFrame=requestAnimationFrame(()=>{wallFrame=0;paintWall()})
}
function jumpMonth(i){
 const area=$('#wall'),m=albumMonths[i]
 if(!area||!m)return
 window.scrollBy(0,area.getBoundingClientRect().top+m.y-$('header').getBoundingClientRect().height-4)
 paintWall()
}
function wallMarker(){
 const el=$('#wall')
 if(!el||!wallLayout)return null
 const distance=-el.getBoundingClientRect().top
 if(distance<0)return null
 const m=albumMonths.filter(t=>t.y<=distance+80).at(-1)
 if(!m)return null
 const row=Math.max(0,Math.floor((distance+80-m.y-44)/wallLayout.step))
 const p=gallery[m.start+Math.min(m.n-1,row*wallLayout.cols)]
 return {id:p.id,hash:p.hash,i:p.i,offset:distance-m.y-row*wallLayout.step}
}
function restoreWall(anchor){
 initialWall()
 const el=$('#wall')
 if(!el||!anchor)return
 const pos=gallery.findIndex(p=>p.id===anchor.id&&(anchor.hash?p.hash===anchor.hash:p.i===anchor.i))
 const m=albumMonths.find(t=>pos>=t.start&&pos<t.start+t.n)
 if(!m)return
 const row=Math.floor((pos-m.start)/wallLayout.cols)
 window.scrollBy(0,el.getBoundingClientRect().top+m.y+row*wallLayout.step+anchor.offset)
 paintWall()
}
function wallAction(k,v){
 if(k==='feedMode'&&feedMode!==v){feedMode=v;render();goTop()}
 if(k==='wallPhoto'&&gallery[+v]){const p=gallery[+v];openPhoto(p.id,p.i,+v)}
 if(k==='photoRecord'&&viewer){const id=viewer.id;exitPhoto();detail(get(id))}
}
window.addEventListener('scroll',updateWall,{passive:true})
window.addEventListener('resize',updateWall)
document.addEventListener('change',e=>{
 if(e.target.id==='wall-month')jumpMonth(+e.target.value)
 if(e.target.matches('.wall-jump input'))$('.wall-jump output').hidden=true
})
document.addEventListener('input',e=>{
 if(!e.target.matches('.wall-jump input'))return
 const i=+e.target.value
 const out=$('.wall-jump output')
 out.hidden=false
 out.textContent=albumMonths[i].key.replace('-','.')
 jumpMonth(i)
})



function eventLink(id){
 const url=new URL(location.pathname,location.origin)
 url.searchParams.set('event',id)
 return url.href
}
async function shareEvent(id){
 const event=get(id)
 if(!event)return
 const url=eventLink(id)
 // Only the event reference travels in the URL. Do not disclose a note or image
 // to a link-preview crawler or include any sign-in state.
 if(navigator.share){
  try{await navigator.share({title:'都聚齐了',url});return}
  catch(e){if(e.name==='AbortError')return}
 }
 try{await navigator.clipboard.writeText(url);toast('链接已复制')}
 catch{
  if(!get(id))return
  modal('分享聚会',`<label class="field">链接<input readonly id="share-url" type="text" value="${esc(url)}"></label>`,secondary('event','返回',id))
  $('#share-url').select()
 }
}
function openSharedEvent(){
 const url=new URL(location.href)
 const id=url.searchParams.get('event')
 if(id===null)return
 url.searchParams.delete('event')
 history.replaceState(null,'',url)
 const event=/^[a-zA-Z0-9_-]{1,60}$/.test(id)?get(id):null
 if(event)detail(event)
 else toast('这条记录已移除或链接无效')
}



let lastHidden=0,syncing=false,needsSync=false,checkTimer=0,lastAction=0,lastChecked=Date.now()
const safeToSync=()=>!leaving&&ticket&&!document.hidden&&!busy&&!workingPhoto&&!viewer&&sheet.hidden&&!timer&&!pointers.size&&!document.activeElement?.matches('input,textarea,select,[contenteditable=true]')
function scheduleSync(){
 clearTimeout(checkTimer)
 if(!needsSync||document.hidden)return
 checkTimer=setTimeout(()=>{
  if(!needsSync)return
  if(!safeToSync()||syncing||Date.now()-lastAction<900)return scheduleSync()
  refreshCloud(true)
 },1200)
}
function redrawAtAnchor(){
 const y=scrollY,pair=pairPosition()
 const anchor=[...document.querySelectorAll('.row,.history-event [data-a=event],.wall-photo')].find(e=>e.getBoundingClientRect().bottom>72)
 const top=anchor?.getBoundingClientRect().top
 const key=anchor?.dataset.v,action=anchor?.dataset.a
 const marker=typeof wallMarker==='function'?wallMarker():null
 render()
 if(marker&&typeof restoreWall==='function')restoreWall(marker)
 else{
  const found=anchor&&[...document.querySelectorAll('.row,.history-event [data-a=event],.wall-photo')].find(e=>e.dataset.a===action&&e.dataset.v===key)
  window.scrollTo(0,found?scrollY+found.getBoundingClientRect().top-top:y)
 }
 restorePairPosition(pair)
}
function showSync(active){
 const b=document.querySelector('[data-a=refresh]')
 if(b){b.classList.toggle('is-syncing',active);b.setAttribute('aria-busy',String(active))}
}
async function refreshCloud(auto=false){
 if(syncing)return
 if(!safeToSync()){
  if(!auto&&document.activeElement?.matches('input[type=search]'))document.activeElement.blur()
  if(!safeToSync()){needsSync=true;return scheduleSync()}
 }
 syncing=true;needsSync=false;showSync(true)
 const initial=snap.revision
 try{
  const fresh=await call('/records?lite=1&covers=1&since='+initial)
  lastChecked=Date.now()
  if(fresh.unchanged||fresh.revision<=snap.revision)return
  // Never advance the optimistic version underneath an edit or an upload.
  if(!safeToSync()||Date.now()-lastAction<800&&auto){needsSync=true;return}
  replaceState(fresh)
  redrawAtAnchor()
 }catch(e){
  if(!auto)toast('同步失败，请稍后重试')
 }finally{syncing=false;showSync(false);scheduleSync()}
}
async function openVersions(){
 if(!snap.lite){versions();return}
 modal('修改历史','<div id="history-loading" class="blank">正在加载…</div>','',true)
 const current=$('#history-loading')
 try{
  const response=await call('/records?history=1')
  if(!current.isConnected)return
  if(response.revision<snap.revision)throw Error()
  replaceState(response)
  snap.lite=true
  redrawAtAnchor()
  versions()
 }catch{
  if(current.isConnected)current.innerHTML=btn('versions','重新加载','secondary')
 }
}
function setupSync(){
 const now=()=>Date.now()
 const ring=document.createElement('div')
 ring.id='refresh-reveal'
 ring.setAttribute('aria-hidden','true')
 ring.innerHTML='<i></i>'
 app.before(ring)
 const threshold=82,hold=58
 let pull=null,pinned=false,returnTimer=0
 function offset(y){
  const shift='translate3d(0,'+y+'px,0)'
  app.style.setProperty('--pull-shift',shift)
  ring.style.transform='translate3d(0,'+(y-hold)/2+'px,0)'
  ring.style.opacity=String(Math.min(1,y/hold))
  ring.firstChild.style.transform='rotate('+Math.min(310,y*310/hold)+'deg)'
 }
 function settle(){
  pull=null
  pinned=false
  document.body.classList.remove('drag-refresh','hold-refresh')
  document.body.classList.add('return-refresh')
  offset(0)
  clearTimeout(returnTimer)
  returnTimer=setTimeout(()=>{
   document.body.classList.remove('return-refresh')
   app.style.removeProperty('--pull-shift')
   returnTimer=0
  },265)
 }
 function cancelPull(){
  if(pull?.drag)settle()
  pull=null
 }
 document.addEventListener('visibilitychange',()=>{
  if(document.hidden){lastHidden=now();cancelPull();clearTimeout(checkTimer);return}
  if(lastHidden&&now()-lastHidden>=300000&&now()-lastChecked>60000)needsSync=true
  lastHidden=0;scheduleSync()
 })
 for(const name of ['scroll','keydown','pointerdown','touchstart','touchmove','input'])document.addEventListener(name,()=>{
  lastAction=now()
 },{passive:true,capture:true})
 document.addEventListener('touchstart',e=>{
  if(pinned||syncing||returnTimer||e.touches.length!==1||scrollY>0||!safeToSync()||e.target.closest('nav,.viewport,.pair-matrix,.scrolltable,.wall-jump,.stage,input,textarea,select'))return cancelPull()
  const t=e.touches[0]
  pull={x:t.clientX,y:t.clientY,distance:0,id:t.identifier,drag:false}
 },{passive:true})
 document.addEventListener('touchmove',e=>{
  if(!pull)return
  const t=e.touches[0]
  if(e.touches.length!==1||t.identifier!==pull.id||scrollY>0||!safeToSync()||syncing)return cancelPull()
  const dx=Math.abs(t.clientX-pull.x),dy=t.clientY-pull.y
  if(!pull.drag){
   if(dy<0||dx>Math.max(8,dy))return cancelPull()
   if(dy<5)return
   pull.drag=true
   document.body.classList.add('drag-refresh')
  }
  if(e.cancelable)e.preventDefault()
  pull.distance=Math.max(0,dy)
  const extra=Math.max(0,dy-threshold)
  offset(Math.min(pull.distance,threshold)*hold/threshold+44*extra/(extra+94))
 },{passive:false})
 document.addEventListener('touchcancel',cancelPull,{passive:true})
 document.addEventListener('touchend',async e=>{
  if(!pull?.drag)return cancelPull()
  const t=e.changedTouches?.[0]
  const distance=t?t.clientY-pull.y:pull.distance
  if(distance<threshold||e.touches.length||(t&&t.identifier!==pull.id)||scrollY>0||syncing||!safeToSync())return cancelPull()
  pull=null
  pinned=true
  document.body.classList.remove('drag-refresh')
  document.body.classList.add('hold-refresh')
  offset(hold)
  try{await refreshCloud()}finally{settle()}
 },{passive:true})
}

function drawMap(){
 const target=$('#content')
 if(target&&page==='map')target.innerHTML=renderMap(matched())
}
function handle(b){
 const k=b.dataset.a,v=b.dataset.v
 if(!k)return
 if(busy)return toast("正在保存，请稍候")
 if(workingPhoto)return toast("正在处理照片，请稍候")
 if(k==='shareEvent'){shareEvent(v);return}
 wallAction(k,v)
 photoActions(k,v)
 if(k==='home'||k==='clear'){mapBack=null;if(k==='home'){page='feed';feedMode='list'}back=null;f=initial();searchOpen=false;resetFrame();render();goTop()}
 if(k==='tab'){mapBack=null;page=v;back=null;searchOpen=!!f.q;resetFrame();render();goTop()}
 if(k==='back'&&back){const old=back;page=old.page;f=old.f;frame=old.progress;back=null;render();window.scrollTo(0,old.pos);restorePairPosition(old.pairPos)}
 if(k==='search'){if(page==='history')page='feed';searchOpen=true;render();goTop();$('#q').focus()}
 if(k==='stopsearch'){searchOpen=false;f.q='';render()}
 if(k==='stat'){stat=v;render()}
 if(k==='metric'||k==='pairPeople'||k==='pairClear'||k==='pairDefault'||k==='pairApply')updatePairs(k,v)
 if(k==='filter')filterDialog(v)
 if(k==='exact'){draft.exact=v==='yes';for(const child of b.parentNode.children)child.classList.toggle('active',child===b)}
 if(['choose','size'].includes(k)){
  const field=k==='choose'?draft.field:k
  if(Array.isArray(draft[field])){
   draft[field]=draft[field].includes(v)?draft[field].filter(x=>x!==v):[...draft[field],v]
   if(field==='people')draft[field].sort(order)
   b.classList.toggle('on')
  }else{draft[field]=v;for(const child of b.parentNode.children)child.classList.toggle('on',child===b)}
 }
 if(k==='apply'||k==='resetfilter')applyFilter(k==='resetfilter')
 if(k==='drill')drill(JSON.parse(v))
 if(k==='detailfilter'){close();f=initial();back=null;page='feed';drill(JSON.parse(v),false)}
 if(k==='event')detail(get(v))
 if(k==='close')close()
 if(k==='menu'||k==='toMenu')menu()
 if(k==='rules')modal('统计口径与隐私',`<div class="note"><h4>场次和天数</h4><p>统计自 2023 年起，按聚会开始日期计算。青苹果历届出席保留全部届次。跨城聚会在各地各计一次。同日不同场分别计数。聚会天数按自然日去重，连续多天含首尾两日。年度、月份、星期按开始日。自定义日期范围匹配与之有交集的整场记录。</p><h4>成员和地点</h4><p>按年龄顺序展示八人。出席次数只按明确姓名统计。“一家”等表述会补全已确认的伴侣。新旧记录均按出席名单去重计人数。没有出席名单的场次只计场次，不计人次。</p><p>地点只需输入一次。地图色块按国内城市、境外国家计，圆点按可识别的具体地点计。地名识别使用离线词典，同名地可能误判。地点不明确时只保留原文，不填色。</p><h4>活动和标签</h4><p>同一场的重复表情只计一次。只统计 emoji，包括国旗。文字放在备注里。活动组合仅代表同场出现。</p><h4>数据与照片</h4><p>附图仅存压缩版，原图请自行保留。图标 Lucide，边界由 DataV、Natural Earth / world-atlas 简化。地名取自 GeoNames（CC BY 4.0）、china-area-data。</p></div>`,'',true)
 if(k==='retryMap'){mapError=false;drawMap()}
 if(k==='add')editForm()
 if(k==='edit')editForm(get(v))
 if(k==='parse'){
  if(!readyGeo.has('places'))return waitToParse(b)
  const s=$('#pasted').value.trim()
  if(!s||s.includes('\n'))return toast('请粘贴一条聚会记录')
  const temp=webLine(s,all.flatMap(r=>r.locations),'',$('#major').checked)
  if(!valid(temp.start)||!valid(temp.end))throw Error('日期无效')
  editing={...temp,id:''};drawForm();toast('请核对日期、人物、地点和活动后再保存')
 }
 if(k==='others')showPeople($('#otherPeople').hidden)
 if(k==='guest')togglePerson(v)
 if(k==='placePick'){const input=$('#otherCity');const a=locationList(input.value).map(p=>p.name);input.value=(a.includes(v)?a.filter(x=>x!==v):[...a,v]).join('、');hintPlaces()}
 if(k==='person')b.classList.toggle('on')
 if(k==='tagPick')toggleActivity(v)
 if(k==='commit')commit()
 if(k==='remove')modal('删除这条记录？',`<p>${esc(get(v).start)}　${esc(titleOf(get(v)))}</p><p>删除后可在「更多 → 修改历史」中恢复。</p>`,secondary('event','取消',v)+btn('delete','确认删除','danger',v))
 if(k==='delete')mutate(v,null)
 if(k==='versions')openVersions()
 if(k==='announcements'||k==='releaseNotes')showReleaseNotes(k==='announcements')
 if(k==='recover'){const h=log[+v];modal('回退这次修改？',`<p>${esc((h.old||h.after).start)}　${esc(titleOf(h.old||h.after))}</p><p>仅回退这一场的内容。当前版本会留在修改历史中。</p>`,secondary('versions','取消')+primary('confirmRecover','回退',v))}
 if(k==='confirmRecover'){const h=log[+v];mutate((h.old||h.after).id,h.old)}
 if(k==='exit')signOut()
 if(k==='refresh')refreshCloud()
 if(k==='wide'){focusId='';wideMap=v==='world';selectedPlace='';camera=null;drawMap()}
 if(k==='place')focusArea(v)
 if(k==='zoom')zoom(+v)
 if(k==='locate')mapFromEvent(v)
 if(k==='mapBack'&&mapBack){const prev=mapBack;mapBack=null;page=prev.page;f=prev.f;back=prev.back;resetFrame();render();window.scrollTo(0,prev.pos);detail(get(prev.id))}
 if(k==='recenter'){selectedPlace='';camera=null;drawMap()}
 if(k==='playmap'){camera=null;focusId='';selectedPlace='';
  const max=matched().length
  if(timer){clearInterval(timer);timer=null}
  else{
   if(!frame||frame>=max)frame=1
   timer=setInterval(()=>{frame=Math.min(frame+1,max);if(frame>=max){clearInterval(timer);timer=null}updateMap()},400)
  }
  drawMap()
 }
}
document.addEventListener('click',ev=>{
 const b=ev.target.closest('[data-a]')
 if(b){try{handle(b)}catch(e){toast(e.message)}}
})
document.addEventListener('keydown',ev=>{
 if(ev.key==='Escape'&&!sheet.hidden&&!workingPhoto&&!busy)close()
 if(ev.key==='Enter'&&ev.target.matches('[role="button"]'))handle(ev.target)
 if(ev.key==='Enter'&&ev.target.id==='q')ev.target.blur()
})
document.addEventListener('input',ev=>{
 const t=ev.target
 if(t.id==='otherCity')hintPlaces()
 if(t.id==='others'&&!ev.isComposing)hintPeople()
 if(t.id==='activity'&&!ev.isComposing)setActivity(t.value)
 if(t.id==='major')hintActivities()
 if(t.id==='q'&&!ev.isComposing){f.q=t.value;resetFrame();const rr=matched();$('#summary').innerHTML=summary(rr);$('#filters').innerHTML=filters();$('#content').innerHTML=content(rr)}
 if(t.id==='frame'){clearInterval(timer);timer=null;frame=+t.value;updateMap()}
})
document.addEventListener('compositionend',ev=>{if(['activity','others','q'].includes(ev.target.id))ev.target.dispatchEvent(new Event('input',{bubbles:true}))})
document.addEventListener('change',ev=>{
 const t=ev.target
 if(t.id==='activity')setActivity(t.value,true)
 if(t.id==='start'&&($('#end').value===editing.start||$('#end').value<t.value))$('#end').value=t.value
 if(t.id==='calyear'){calendarYear=t.value;render()}
 if(t.id==='statcity'){statCity=t.value;render()}
})

render();setupSync();openSharedEvent();void initDrafts()
 }catch(e){
   starting=false;ticket='';gateButton.disabled=!endpoint
   explanation.textContent=e.name==='Error'?e.message:'打开失败，请检查网络后重试。'
 }
}
el('#login').onsubmit=e=>{e.preventDefault();if(endpoint)start('cloud')}
tryResume()
