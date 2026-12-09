-- Extra databases on the local PostgreSQL server (the default database, registrydb, is created by the image):
-- the decision audit log and OpenFGA's datastore, used by the durable compose overlay, and the approval service's
-- approvaldb (which also creates itself on first start, for volumes made before it existed).
CREATE DATABASE auditdb;
CREATE DATABASE approvaldb;
CREATE DATABASE openfga;
