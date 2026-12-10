#!/usr/bin/env python3
"""DSN-parsing corpus: databricks:// URLs whose parsed config shows in the OpenSession
request (namespace, Authorization) and in the 'error connecting: host= port= httpPath='
error text (the mock answers OpenSession with an error status)."""
import json
scen = {"self_url": "https://dbc-mock.cloud.databricks.com", "host_metadata": {"status": 404, "body": ""},
        "feature_flags": {"status": 200, "body": {"flags": []}},
        "open_session": {"status_code": 3, "error_message": "stop here"}, "queries": []}
json.dump(scen, open("scen/dsn_stop.json", "w"))
H = "dbc-mock.cloud.databricks.com"
urls = [
 f"databricks://{H}:443/sql/1.0/warehouses/abc?catalog=c&schema=s&token=t",
 f"databricks://{H}:0443/sql/1.0/warehouses/abc?catalog=c&token=t",
 f"databricks://{H}:443/?catalog=c&token=t",
 f"databricks://{H}:443?catalog=c&token=t",
 f"databricks://{H}:443/a%20b/c?catalog=c&token=t",
 f"databricks://{H}:443/p?catalog=a%26b&token=t",
 f"databricks://{H}:443/p?catalog=a%3Db&token=t",
 f"databricks://{H}:443/p?catalog=a%20b&schema=%C3%BC&token=t",
 f"databricks://{H}:443/p?catalog=a%23b&token=t",
 f"databricks://{H}:443/p?catalog=a%25b&token=t",
 f"databricks://{H}:443/p?catalog=a%2Bb&token=t",
 f"databricks://{H}:443/p?catalog=c&token=a%3Ab",
 f"databricks://{H}:443/p?catalog=c&token=a%40b",
 f"databricks://{H}:443/p?catalog=c&token=a%2Fb",
 f"databricks://{H}:443/p?catalog=c&token=a%25b",
 f"databricks://{H}:443/p?catalog=c&token=a%3Fb",
 f"databricks://{H}:443/p?catalog=c&token=a%23b",
 f"databricks://{H}:443/p?catalog=c&client_id=i&client_secret=s%26x",
 f"databricks://{H}:443/p?catalog=c&schema=s&client_id=i%3D&client_secret=s",
 f"databricks://{H}:99999/p?catalog=c&token=t",
 f"databricks://{H}:443/p?catalog=c&token=t&extra=1",
 f"databricks://{H}:443/p?catalog=c&catalog=d&token=t",
 f"databricks://user:pw@{H}:443/p?catalog=c&token=t",
 f"databricks://{H}/p?catalog=c&token=t",
 f"databricks://{H}:443/p?schema=s&token=t",
 f"databricks://{H}:443/p?catalog=c",
 f"databricks://{H}:443/p?catalog=c&token=t&client_id=i&client_secret=s",
 f"databricks://{H}:443/p?catalog=c&client_id=i",
 f"databricks://{H}:443/p?catalog=c&schema=&token=t",
 f"databricks://{H}:443/sql/protocolv1/o/123/0123-456789-abc?catalog=c&token=t",
 f"databricks://{H}:443/p?catalog=c&schema=s%26timezone%3DUTC&token=t",
 f"databricks://{H}:443/p?catalog=c&schema=s%26maxRows%3D5&token=t",
]
json.dump(urls, open("dsn_urls.json", "w"), indent=1)
print(len(urls))
