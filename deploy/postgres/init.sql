-- Extra databases on the local PostgreSQL server (the default database, registrydb, is created by the image):
-- the decision audit log and OpenFGA's datastore, used by the durable compose overlay.
CREATE DATABASE auditdb;
CREATE DATABASE openfga;
