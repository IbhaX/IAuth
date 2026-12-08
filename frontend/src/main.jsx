import React,{useEffect}from'react';
import{createRoot}from'react-dom/client';
import{BrowserRouter,Route,Routes,useLocation}from'react-router-dom';
import Login from './Login';
const Account=React.lazy(()=>import('./Account'));
const AdminSecurity=React.lazy(()=>import('./AdminSecurity'));
import './style.css';

function LegacyPage({module}){
  useEffect(()=>{
    let cancelled=false;
    const previousBody=document.body.innerHTML;
    const previousTitle=document.title;
    document.head.querySelectorAll('[data-legacy="true"]').forEach(node=>node.remove());
    fetch(`/__legacy/${module}${location.search}`,{credentials:'same-origin',cache:'no-store'})
      .then(response=>{if(!response.ok)throw new Error('Unable to load iAuth page');return response.text()})
      .then(async html=>{
        if(cancelled)return;
        const page=new DOMParser().parseFromString(html,'text/html');
        document.title=page.title||'iAuth · IbhaX';
        for(const key of ['data-invoker-app','data-invoker-theme','data-invoker-scheme']){
          const value=page.documentElement.getAttribute(key);if(value)document.documentElement.setAttribute(key,value);
        }
        page.head.querySelectorAll('style,link[rel="stylesheet"]').forEach(node=>{
          const copy=node.cloneNode(true);copy.dataset.legacy='true';document.head.append(copy);
        });
        const runScript=(source,target)=>new Promise(resolve=>{
          const script=document.createElement('script');
          for(const attr of source.attributes)if(attr.name!=='src')script.setAttribute(attr.name,attr.value);
          if(source.src){script.src=source.src;script.onload=resolve;script.onerror=resolve;target.append(script);}
          else{script.textContent=source.textContent;target.append(script);resolve();}
        });
        for(const script of page.head.querySelectorAll('script')){if(cancelled)return;await runScript(script,document.head);}
        document.body.innerHTML=page.body.innerHTML;
        for(const script of page.body.querySelectorAll('script')){if(cancelled)return;await runScript(script,document.body);}
      }).catch(error=>{if(!cancelled)console.error(error);});
    return()=>{cancelled=true;document.body.innerHTML=previousBody;document.title=previousTitle;document.querySelectorAll('[data-legacy="true"]').forEach(node=>node.remove());};
  },[module]);
  return null;
}
function RouteView(){
  const {pathname}=useLocation();
  if(pathname==='/sso/login')return <Login/>;
  if(pathname==='/account')return <React.Suspense fallback={null}><Account/></React.Suspense>;
  if(pathname==='/')return <LegacyPage module="admin"/>;
  if(pathname==='/admin/security')return <React.Suspense fallback={null}><AdminSecurity/></React.Suspense>;
  return <React.Suspense fallback={null}><Account/></React.Suspense>;
}
function App(){return <BrowserRouter><Routes><Route path="*" element={<RouteView/>}/></Routes></BrowserRouter>;}
createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);

if('serviceWorker' in navigator&&window.isSecureContext)addEventListener('load',()=>navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(()=>{}));
