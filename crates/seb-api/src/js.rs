//! In-page extractors shared by the CDP browser driver and the in-app SEB bridge.

pub const MARKDOWN_JS: &str = r##"
(function(o){
  var norm=function(s){return String(s==null?'':s).replace(/\s+/g,' ').trim();};
  var vis=function(el){
    if(!el||!el.getBoundingClientRect)return false;
    var st=window.getComputedStyle(el);
    if(st.display==='none'||st.visibility==='hidden'||st.opacity==='0')return false;
    var r=el.getBoundingClientRect();
    return r.width>0&&r.height>0;
  };
  var root=o.selector?document.querySelector(o.selector):document.body;
  if(!root)return {url:location.href,title:document.title,mode:o.mode,content:'',length:0,truncated:false,links:[],fields:[],error:'selector not found: '+o.selector};
  function table(t){
    var rows=[].slice.call(t.querySelectorAll('tr'));if(!rows.length)return '';
    var grid=rows.map(function(tr){return [].slice.call(tr.children).map(function(c){return norm(c.innerText||c.textContent);});});
    var w=Math.max.apply(null,grid.map(function(r){return r.length;}));
    var out=[];
    grid.forEach(function(row,i){
      var padded=row.concat(Array(w-row.length).fill(''));
      out.push('| '+padded.join(' | ')+' |');
      if(i===0)out.push('| '+padded.map(function(){return '---';}).join(' | ')+' |');
    });
    return out.join('\n');
  }
  function render(node){
    var out='';
    var kids=node.childNodes||[];
    for(var i=0;i<kids.length;i++){
      var child=kids[i];
      if(child.nodeType===3){var t=child.textContent.replace(/\s+/g,' ');if(t.trim())out+=t;continue;}
      if(child.nodeType!==1)continue;
      var tag=child.tagName.toLowerCase();
      if(['script','style','noscript','svg','template','head'].indexOf(tag)>=0)continue;
      if(!vis(child))continue;
      switch(tag){
        case 'h1':case 'h2':case 'h3':case 'h4':case 'h5':case 'h6':
          out+='\n\n'+'#'.repeat(Number(tag[1]))+' '+norm(render(child))+'\n\n';break;
        case 'p':out+='\n\n'+render(child).trim()+'\n';break;
        case 'br':out+='\n';break;
        case 'hr':out+='\n\n---\n\n';break;
        case 'strong':case 'b':out+='**'+render(child).trim()+'**';break;
        case 'em':case 'i':out+='*'+render(child).trim()+'*';break;
        case 'code':out+='`'+child.textContent+'`';break;
        case 'pre':out+='\n\n```\n'+String(child.textContent).replace(/\n+$/,'')+'\n```\n\n';break;
        case 'a':{
          var href=child.getAttribute('href')||'';
          var label=norm(render(child))||href;
          out+=href?'['+label+']('+child.href+')':label;break;
        }
        case 'img':out+='!['+(child.getAttribute('alt')||'')+']('+child.src+')';break;
        case 'ul':case 'ol':{
          out+='\n';
          var lis=[].slice.call(child.children).filter(function(c){return c.tagName.toLowerCase()==='li';});
          lis.forEach(function(li,j){
            out+=(tag==='ol'?(j+1)+'. ':'- ')+norm(render(li)).replace(/\n+/g,' ')+'\n';
          });
          out+='\n';break;
        }
        case 'li':out+=render(child);break;
        case 'table':out+='\n\n'+table(child)+'\n\n';break;
        case 'button':out+=' [button: '+norm(render(child))+'] ';break;
        case 'input':out+=' [input:'+(child.type||'text')+(child.value?'="'+child.value+'"':'')+'] ';break;
        case 'textarea':out+=' [textarea'+(child.value?':"'+child.value+'"':'')+'] ';break;
        case 'select':out+=' [select'+(child.value?'="'+child.value+'"':'')+'] ';break;
        case 'iframe':out+=' [iframe: '+(child.src||'')+'] ';break;
        default:out+=render(child);
      }
    }
    return out;
  }
  var markdown=render(root).replace(/\n{3,}/g,'\n\n').trim();
  var text=norm(root.innerText||root.textContent||'');
  var links=[].slice.call(root.querySelectorAll('a[href]')).slice(0,300).map(function(a){
    return {text:norm(a.innerText||a.textContent).slice(0,160),href:a.href};
  });
  var fields=[].slice.call(root.querySelectorAll('input,textarea,select,button')).slice(0,300).map(function(el){
    return {tag:el.tagName.toLowerCase(),type:el.type||null,name:el.name||null,id:el.id||null,
            placeholder:el.placeholder||null,text:norm(el.innerText||el.textContent).slice(0,120)};
  });
  var content=o.mode==='html'?root.innerHTML:(o.mode==='text'?text:markdown);
  var truncated=false;
  if(o.maxChars&&content.length>o.maxChars){content=content.slice(0,o.maxChars);truncated=true;}
  return {url:location.href,title:document.title,mode:o.mode,content:content,
          length:content.length,truncated:truncated,links:links,fields:fields};
})(__OPTS__)
"##;

pub const FIND_JS: &str = r##"
(function(o){
  var norm=function(s){return String(s==null?'':s).replace(/\s+/g,' ').trim();};
  var vis=function(el){
    if(!el||!el.getBoundingClientRect)return false;
    var st=window.getComputedStyle(el);
    if(st.display==='none'||st.visibility==='hidden'||st.opacity==='0')return false;
    var r=el.getBoundingClientRect();
    return r.width>0&&r.height>0;
  };
  var pick=null;
  if(o.selector){
    var els=document.querySelectorAll(o.selector);
    for(var i=0;i<els.length;i++){if(vis(els[i])){pick=els[i];break;}}
    if(!pick&&els.length)pick=els[0];
  }else if(o.text){
    var all=document.querySelectorAll('a,button,input,select,textarea,label,li,td,th,span,div,p,h1,h2,h3,h4,h5,h6');
    var best=null,bestArea=1e15;
    for(var j=0;j<all.length;j++){
      var el=all[j];
      if(!vis(el))continue;
      var t=norm(el.innerText||el.textContent||el.value||'');
      if(!t)continue;
      var hit=o.exact?(t===o.text):(t.indexOf(o.text)>=0);
      if(!hit)continue;
      var r=el.getBoundingClientRect();
      var area=r.width*r.height;
      if(area<bestArea){bestArea=area;best=el;}
    }
    pick=best;
  }
  if(!pick)return {found:false};
  try{pick.scrollIntoView({block:'center',inline:'center'});}catch(e){}
  var rect=pick.getBoundingClientRect();
  return {found:true,x:rect.left+rect.width/2,y:rect.top+rect.height/2,
          tag:pick.tagName.toLowerCase(),text:norm(pick.innerText||pick.textContent||'').slice(0,120)};
})(__OPTS__)
"##;

pub const FOCUS_JS: &str = r##"
(function(o){
  var el=document.querySelector(o.selector);
  if(!el)return {found:false};
  el.focus();
  if(o.clear){ if('value' in el){el.value='';el.dispatchEvent(new Event('input',{bubbles:true}));} else {el.textContent='';} }
  return {found:true,tag:el.tagName.toLowerCase(),value:('value' in el)?el.value:null};
})(__OPTS__)
"##;


/// Find by selector/text and click in-page (in-app WebKit bridge has no CDP input).
pub const CLICK_JS: &str = r##"
(function(o){
  var norm=function(s){return String(s==null?'':s).replace(/\s+/g,' ').trim();};
  var vis=function(el){
    if(!el||!el.getBoundingClientRect)return false;
    var st=window.getComputedStyle(el);
    if(st.display==='none'||st.visibility==='hidden'||st.opacity==='0')return false;
    var r=el.getBoundingClientRect();
    return r.width>0&&r.height>0;
  };
  var pick=null;
  if(o.selector){
    var els=document.querySelectorAll(o.selector);
    for(var i=0;i<els.length;i++){if(vis(els[i])){pick=els[i];break;}}
    if(!pick&&els.length)pick=els[0];
  }else if(o.text){
    var all=document.querySelectorAll('a,button,input,select,textarea,label,li,td,th,span,div,p,h1,h2,h3,h4,h5,h6');
    var best=null,bestArea=1e15;
    for(var j=0;j<all.length;j++){
      var el=all[j];
      if(!vis(el))continue;
      var t=norm(el.innerText||el.textContent||el.value||'');
      if(!t)continue;
      var hit=o.exact?(t===o.text):(t.indexOf(o.text)>=0);
      if(!hit)continue;
      var r=el.getBoundingClientRect();
      var area=r.width*r.height;
      if(area<bestArea){bestArea=area;best=el;}
    }
    pick=best;
  }
  if(!pick)return {found:false};
  try{pick.scrollIntoView({block:'center',inline:'center'});}catch(e){}
  pick.click();
  return {found:true,tag:pick.tagName.toLowerCase(),text:norm(pick.innerText||pick.textContent||'').slice(0,120)};
})(__OPTS__)
"##;

/// Focus a field, clear/append text, fire input+change, optionally submit the form.
pub const FILL_JS: &str = r##"
(function(o){
  var el=document.querySelector(o.selector);
  if(!el)return {found:false};
  el.focus();
  if(o.clear){ if('value' in el){el.value='';} else {el.textContent='';} }
  if('value' in el){ el.value=(el.value||'')+o.text; } else { el.textContent=(el.textContent||'')+o.text; }
  el.dispatchEvent(new Event('input',{bubbles:true}));
  el.dispatchEvent(new Event('change',{bubbles:true}));
  if(o.submit){ var f=el.form; if(f){ if(f.requestSubmit){f.requestSubmit();} else {f.submit();} } }
  return {found:true,tag:el.tagName.toLowerCase(),value:('value' in el)?el.value:null};
})(__OPTS__)
"##;
