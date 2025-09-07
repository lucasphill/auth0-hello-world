import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { Auth0Provider } from '@auth0/auth0-react'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Auth0Provider
      domain="dev-xxx.us.auth0.com"
      clientId="xxx"
      authorizationParams={{
        redirect_uri: window.location.origin,
        audience: 'https://loadlens.com.br',
      }}
    >
      <App />
    </Auth0Provider>
  </StrictMode>,
)
