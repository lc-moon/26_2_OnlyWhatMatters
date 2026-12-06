import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// 개발 중(npm run dev)에는 /api 요청을 FastAPI(8000)로 넘긴다. 시연은 빌드해서 FastAPI가 화면까지 낸다
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://localhost:8000" } },
});
