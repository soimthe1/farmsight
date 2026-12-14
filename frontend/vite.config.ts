import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The API's port has to be discoverable, not assumed. scripts/dev.ps1 takes an
// -ApiPort switch (you need it when something else already holds 8000 - the
// other apps in this product line default there too), and it exports the port
// it actually used as FARMSIGHT_API_PORT. Without reading it here, moving the API
// silently left this proxy pointing at 8000, where a DIFFERENT application
// answers - and a different app returns 404 for /api/v1/auth/login, which
// reads as "the login route is missing" rather than "you are talking to the
// wrong server".
const apiPort = process.env.FARMSIGHT_API_PORT ?? '8000'
const grafanaPort = process.env.FARMSIGHT_GRAFANA_PORT ?? '3000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Reachable from other machines, not only this one: the console is opened from operators' desks.
    host: true,
    proxy: {
      // Dev proxy so the browser talks to one origin and cookies behave the
      // same way they will behind nginx in production.
      '/api': { target: `http://localhost:${apiPort}`, changeOrigin: true },
      '/grafana': { target: `http://localhost:${grafanaPort}`, changeOrigin: true }
    }
  },
  build: { outDir: 'dist', sourcemap: false }
})
