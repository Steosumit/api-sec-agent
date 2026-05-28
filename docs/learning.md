# Overview

As always it documents what I learned through the building process

---

# Format

_idea_ : _explanation_

## HAR Format

HTTP Archive is a file that stores extensive logging about a web browser's interection

Example:

```json
{
  "log": {
    "version": "1.2",
    "creator": {
      "name": "Playwright",
      "version": "1.49.0"
    },
    "pages": [
      {
        "startedDateTime": "2026-05-27T16:45:00.123Z",
        "id": "page_0",
        "title": "Dashboard",
        "pageTimings": {
          "onContentLoad": 450,
          "onLoad": 820
        }
      }
    ],
    "entries": [
      {
        "pageref": "page_0",
        "startedDateTime": "2026-05-27T16:45:01.500Z",
        "time": 120,
        "request": {
          "method": "POST",
          "url": "https://api.target-app.local/v1/users/profile/update",
          "httpVersion": "HTTP/2",
          "cookies": [],
          "headers": [
            { "name": "Host", "value": "api.target-app.local" },
            { "name": "Authorization", "value": "Bearer eyJhbGciOiJIUzI1NiIsIn..." },
            { "name": "Content-Type", "value": "application/json" }
          ],
          "queryString": [],
          "headersSize": 280,
          "bodySize": 54,
          "postData": {
            "mimeType": "application/json",
            "text": "{\"username\":\"dummy_user\",\"bio\":\"Testing CrewAI Agent\"}"
          }
        },
        "response": {
          "status": 200,
          "statusText": "OK",
          "httpVersion": "HTTP/2",
          "cookies": [],
          "headers": [
            { "name": "Content-Type", "value": "application/json; charset=utf-8" },
            { "name": "X-Powered-By", "value": "Express" }
          ],
          "content": {
            "size": 78,
            "mimeType": "application/json",
            "text": "{\"status\":\"success\",\"updatedAt\":\"2026-05-27T16:45:01.610Z\",\"role\":\"user\"}"
          },
          "redirectURL": "",
          "headersSize": 150,
          "bodySize": 78
        },
        "cache": {},
        "timings": {
          "blocked": 0,
          "dns": 2,
          "connect": 15,
          "ssl": 10,
          "send": 1,
          "wait": 90,
          "receive": 2
        }
      }
    ]
  }
}
```