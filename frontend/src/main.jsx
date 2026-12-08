import React from'react';
import{createRoot}from'react-dom/client';
import{BrowserRouter,Route,Routes,useLocation}from'react-router-dom';
import Login from './Login';
const Account=React.lazy(()=>import('./account/AccountApp'));
const Admin=React.lazy(()=>import('./Admin'));
const AdminSecurity=React.lazy(()=>import('./AdminSecurity'));
import './style.css';

function RouteView(){
  const {pathname}=useLocation();
  if(pathname==='/sso/login')return <Login/>;
  if(pathname==='/account'||pathname.startsWith('/account/'))return <React.Suspense fallback={null}><Account/></React.Suspense>;
  if(pathname==='/')return <React.Suspense fallback={null}><Admin/></React.Suspense>;
  if(pathname==='/admin/security')return <React.Suspense fallback={null}><AdminSecurity/></React.Suspense>;
  return <React.Suspense fallback={null}><Account/></React.Suspense>;
}
function App(){return <BrowserRouter><Routes><Route path="*" element={<RouteView/>}/></Routes></BrowserRouter>;}
createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);

if('serviceWorker' in navigator&&window.isSecureContext)addEventListener('load',()=>navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(()=>{}));
