FROM node:20-alpine AS build
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
# 生产构建只访问同源服务。身份在运行时由认证代理验证。
ENV VITE_EVENT_CHAT_ENABLED=false
RUN pnpm build && pnpm verify:production-build

FROM nginx:1.27-alpine
RUN apk add --no-cache ca-certificates curl
COPY --from=build /app/dist /usr/share/nginx/html
# 只有生产模板挂载并成功渲染后才提供访问。
RUN printf 'server { listen 80; return 503; }\n' > /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
