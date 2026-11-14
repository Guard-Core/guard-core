AWS_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_RANGES_URL = "https://www.gstatic.com/ipranges/cloud.json"
AZURE_DOWNLOAD_PAGE_URL = (
    "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
)
DIGITALOCEAN_RANGES_URL = "https://www.digitalocean.com/geo/google.csv"
LINODE_RANGES_URL = "https://geoip.linode.com/"
VULTR_RANGES_URL = "https://geofeed.constant.com/?json"

RANGE_URL_BY_PROVIDER = {
    "AWS": AWS_RANGES_URL,
    "GCP": GCP_RANGES_URL,
    "Azure": AZURE_DOWNLOAD_PAGE_URL,
    "DigitalOcean": DIGITALOCEAN_RANGES_URL,
    "Linode": LINODE_RANGES_URL,
    "Vultr": VULTR_RANGES_URL,
}
