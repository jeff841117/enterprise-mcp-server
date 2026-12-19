-- 容器第一次啟動時以 superuser 執行。
-- 最小權限：伺服器用 emcp_app 連線，它不是任何資料表的 owner，所以刪不掉觸發器；
-- 對 audit_logs 只有 SELECT / INSERT，連 UPDATE / DELETE / TRUNCATE 的權限都沒有。

CREATE ROLE emcp_owner LOGIN PASSWORD 'emcp_owner';
CREATE ROLE emcp_app LOGIN PASSWORD 'emcp_app';

CREATE DATABASE emcp_ops OWNER emcp_owner;
CREATE DATABASE emcp_audit OWNER emcp_owner;

\connect emcp_ops
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO emcp_owner;
GRANT USAGE ON SCHEMA public TO emcp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE emcp_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO emcp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE emcp_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO emcp_app;

\connect emcp_audit
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO emcp_owner;
GRANT USAGE ON SCHEMA public TO emcp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE emcp_owner IN SCHEMA public
    GRANT SELECT, INSERT ON TABLES TO emcp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE emcp_owner IN SCHEMA public
    GRANT USAGE ON SEQUENCES TO emcp_app;
