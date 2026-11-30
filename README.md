# Immutability Extension 2.0 — Running on PostgreSQL 19.0

Docker Engine and Docker Compose are required. From the project root:

```bash
read -rsp 'PostgreSQL password: ' POSTGRES_PASSWORD; echo
export POSTGRES_PASSWORD
docker compose -f compose.yaml up -d --build --wait
docker compose -f compose.yaml exec db psql -U imex -d imex
```

The image is based on `postgres:19.0-trixie`. The extension is compiled inside
the image using GCC 14 and headers matching the PostgreSQL version. PostgreSQL
starts with the extension preloaded and the background scheduler enabled for
the `imex` database. Building the image and requesting TSA timestamps require
internet access. The [FreeTSA](https://www.freetsa.org/index_en.php) root
certificate is added to the image during the build.

In the `psql` session:

```sql
CREATE EXTENSION immutability_extension WITH SCHEMA public;
SELECT public.init();
```

Save the entire returned `BEGIN/END` block outside the database. It contains
the private recovery key and is displayed only during the first initialization.

To protect a table:

```sql
CREATE TABLE public.documents(id bigint PRIMARY KEY, body text);
INSERT INTO public.documents VALUES (1, 'First record');
SELECT public.table_add('public.documents');
INSERT INTO public.documents VALUES (2, 'New record');
SELECT * FROM public.documents ORDER BY id;
```

The initial archive is created in the background. Protected tables allow
`INSERT` and reads; `UPDATE`, `DELETE`, and `TRUNCATE` are blocked.

To connect from the host, use `127.0.0.1:5433`, database and user `imex`, and
the password entered above. PostgreSQL data and the extension archive persist
in a Docker volume.

```bash
docker compose -f compose.yaml logs -f db
docker compose -f compose.yaml down
```

`down` stops the container and preserves its data. When restarting with the
same volume, you do not need to run `CREATE EXTENSION` or `init()` again.
The password environment variable takes effect only when creating a new cluster.
