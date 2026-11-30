import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// dfx writes CANISTER_ID_BACKEND and DFX_NETWORK into ../.env on deploy.
export default defineConfig({
  plugins: [react()],
  envDir: '..',
  envPrefix: ['VITE_', 'CANISTER_', 'DFX_'],
});
