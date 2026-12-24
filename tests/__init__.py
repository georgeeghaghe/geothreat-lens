
import os

# Tests must never reach the internet: no background breach-feed download.
os.environ.setdefault("GEOTHREAT_OFFLINE", "1")
