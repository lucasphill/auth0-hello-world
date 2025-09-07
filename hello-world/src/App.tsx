import { useEffect, useState } from 'react'
import './App.css'
import LoginButton from './components/loginButton/loginButton'
import LogoutButton from './components/logoutButton/logoutButton'
import Profile from './components/profile/profile'
import Private from './pages/private'
import PrivateScoped from './pages/privateScoped'
import { useAuth0 } from '@auth0/auth0-react'

function App() {
  const { isAuthenticated } = useAuth0();

  return (
    <>
      <h1>Vite + React + Auth0</h1>
      {!isAuthenticated ? 
      <div className="card">
        <LoginButton />
      </div>: 
      <div className="card">
        <LogoutButton />
      </div>}
      
      <div className="card">
        <Profile />
      </div>
      <div className="card">
        <Private />
      </div>
      <div className="card">
        <PrivateScoped />
      </div>
    </>
  )
}

export default App
