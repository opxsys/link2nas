import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App.tsx'
import './index.css'
import { applyStoredTheme } from './lib/themes.ts'
import { captureMagnetFromLocation } from './lib/magnet.ts'

// Apply stored preference synchronously before first render to avoid a flash.
applyStoredTheme()

// Takes a magnet: link out of the URL before the router or any request sees it.
captureMagnetFromLocation()
// A link received by an already open /magnet page only changes the fragment.
window.addEventListener('hashchange', () => {
  if (captureMagnetFromLocation()) window.location.reload()
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
)
