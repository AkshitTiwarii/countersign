/**
 * Package-name checks for installs an agent runs: names one typo away from a popular package are the
 * most common way malware reaches a developer machine, and an agent reproducing a name it half
 * remembers is exactly how that typo happens. Offline and deterministic: a list of popular names and
 * an edit distance.
 */

const NPM = `react react-dom next vue nuxt svelte angular preact solid-js express fastify koa hono nestjs lodash underscore
axios node-fetch got ky superagent request chalk commander yargs inquirer ora debug dotenv cross-env nodemon
typescript ts-node tsx esbuild vite webpack rollup parcel babel-loader @babel/core eslint prettier jest vitest
mocha chai sinon cypress playwright puppeteer jsdom cheerio moment dayjs date-fns luxon uuid nanoid zod yup joi
ajv classnames clsx tailwindcss postcss autoprefixer sass styled-components emotion redux zustand jotai mobx
rxjs graphql apollo-server prisma drizzle-orm mongoose sequelize typeorm knex pg mysql mysql2 sqlite3
better-sqlite3 redis ioredis socket.io ws bcrypt bcryptjs jsonwebtoken passport cors helmet multer body-parser
cookie-parser express-session morgan winston pino bunyan sharp jimp aws-sdk firebase stripe openai
@anthropic-ai/sdk langchain discord.js telegraf twilio nodemailer handlebars ejs pug marked markdown-it
highlight.js prismjs three d3 chart.js echarts leaflet electron react-native expo jquery bootstrap
fs-extra glob rimraf mkdirp semver minimist yaml js-yaml xml2js papaparse csv-parse qs path-to-regexp
async bluebird immer ramda framer-motion motion lucide-react react-router react-router-dom swr
@tanstack/react-query husky lint-staged concurrently npm-run-all shelljs execa zx colors kleur picocolors
webpack-cli serve http-server pm2 forever turbo lerna nx`;

const PYPI = `requests urllib3 httpx aiohttp flask django fastapi starlette uvicorn gunicorn numpy pandas scipy
matplotlib seaborn plotly scikit-learn tensorflow torch torchvision keras transformers datasets tokenizers
openai anthropic langchain llama-index pydantic sqlalchemy psycopg2 psycopg2-binary pymysql pymongo redis
celery boto3 botocore awscli google-cloud-storage azure-storage-blob pillow opencv-python beautifulsoup4
lxml selenium playwright scrapy pytest pytest-cov tox nox black flake8 pylint mypy ruff isort pre-commit
setuptools wheel pip virtualenv poetry pipenv click typer rich tqdm colorama python-dotenv pyyaml toml
jinja2 markupsafe werkzeug itsdangerous cryptography pyjwt bcrypt paramiko fabric invoke python-dateutil
pytz arrow pendulum six attrs packaging certifi idna charset-normalizer chardet simplejson ujson orjson
protobuf grpcio websockets websocket-client twisted gevent eventlet jupyter notebook ipython ipykernel
nltk spacy gensim xgboost lightgbm catboost statsmodels sympy networkx dask polars pyarrow streamlit
gradio discord.py python-telegram-bot tweepy slack-sdk stripe twilio sendgrid docker kubernetes ansible
pyinstaller cython numba joblib psutil pexpect sh watchdog schedule apscheduler marshmallow alembic`;

const KNOWN_OK = new Set(["preact", "nest", "react-dom", "vitest", "yarn", "pnpm", "tsup", "chai", "ky", "got", "pug", "ejs"]);

const list = (s: string) => new Set(s.split(/\s+/).filter(Boolean));
const POPULAR: Record<string, Set<string>> = { npm: list(NPM), pypi: list(PYPI) };

const norm = (eco: string, name: string) => (eco === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name.toLowerCase());

/** Optimal-string-alignment distance (insert, delete, substitute, swap neighbours), capped at 3. */
export function editDistance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0]![j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i]![j] = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i]![j] = Math.min(d[i]![j]!, d[i - 2]![j - 2]! + 1);
    }
  }
  return Math.min(3, d[a.length]![b.length]!);
}

/** The bare package name from an install argument: drops versions, extras and tags. */
export function packageName(eco: string, spec: string): string | null {
  if (/^(https?:|git\+|git:|file:|\.{0,2}\/|[A-Za-z]:\\)/.test(spec) || spec.endsWith(".whl") || spec.endsWith(".tgz") || spec.endsWith(".tar.gz")) return null;
  if (eco === "npm") {
    const m = spec.match(/^(@[^/]+\/[^@]+|[^@]+)/);
    return m ? m[1]! : null;
  }
  const m = spec.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/);
  return m ? m[1]! : null;
}

/** The popular package this name looks like a misspelling of, if any. */
export function lookalikeOf(eco: string, raw: string): string | null {
  const pop = POPULAR[eco];
  if (!pop) return null;
  const name = norm(eco, raw);
  if (pop.has(name) || KNOWN_OK.has(name)) return null;
  for (const p of pop) {
    const n = norm(eco, p);
    if (n.length < 4) continue;
    const dist = editDistance(name, n);
    if (dist === 1 && (n.length >= 5 || name.length >= n.length)) return p;
    // Same name with separators or a suffix shuffled: react-js, requests2, python-requests.
    const squash = (s: string) => s.replace(/[-_.]/g, "");
    if (squash(name) === squash(n) && name !== n) return p;
    if ([`${n}js`, `${n}-js`, `${n}2`, `python-${n}`, `py${n}`, `${n}-python`, `${n}-dev`].includes(name)) return p;
  }
  return null;
}
