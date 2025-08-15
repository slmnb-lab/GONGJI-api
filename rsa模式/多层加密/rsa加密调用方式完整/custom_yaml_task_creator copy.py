from gj_request import GjRequest
import base64

if __name__ == "__main__":

  gjRequest = GjRequest(
      base_url="https://openapi.suanli.cn",
      api_key="a98358b0-4ca2-4600-aecd-d41b877d8555-20250811175925",
      private_key_path="./private.key",
      public_key_path="./public.pem",
      private_key_pwd=None,
  )

  # 1. 先获取初始yaml
  deployment_yaml = gjRequest.request(
      is_encrypt=True,
      uri="/api/deployment/task/encrypt/check",
      json_data={
          "task_name": "d08131907-hivisionidphotoslate",
          "resources": [
              {
                  "mark": "ha8GDGEAORN3a9Hhu7X+W/lveP9CW2eBkI+oB/QJLRcfvP7UMvAlhbDPib2YTSwc3AN4DULuanCCqEj1LwDsR/IhlpYRSzIvKasM+AcJsuNXRGWqp1qI1Tx3A4TqmQRdHvNEuWujXhXT3lnxCT/0ysk+OmC4WeIxe+zEUhoqUglpD17PYCIXbScXzAe9",
              }
          ],
          "points": 1,
          "services": [
              {
                  "service_name": "d1755083250805-94891",
                  "service_image": "harbor.suanleme.cn/huang5876/hivision_idphotos:latest",
                  "remote_ports": [],
              }
          ],
      }
  ).json().get("data", {}).get("deployment_yaml", None)

  # 2. base64解码
  deployment_yaml = base64.b64decode(deployment_yaml).decode("utf-8")
  # todo 3. 修改yaml内容
  # 4 base64编码
  deployment_yaml = base64.b64encode(deployment_yaml.encode("utf-8")).decode("utf-8")

  # 5. 再次校验
  deployment_yaml = gjRequest.request(
      is_encrypt=True,
      uri="/api/deployment/task/encrypt/check",
      json_data={
          "deployment_yaml": deployment_yaml,
          "task_name": "d08131907-hivisionidphotoslate",
          "resources": [
              {
                  "mark": "ha8GDGEAORN3a9Hhu7X+W/lveP9CW2eBkI+oB/QJLRcfvP7UMvAlhbDPib2YTSwc3AN4DULuanCCqEj1LwDsR/IhlpYRSzIvKasM+AcJsuNXRGWqp1qI1Tx3A4TqmQRdHvNEuWujXhXT3lnxCT/0ysk+OmC4WeIxe+zEUhoqUglpD17PYCIXbScXzAe9",
              }
          ],
          "points": 1,
          "services": [
              {
                  "service_name": "d1755083250805-94891",
                  "service_image": "harbor.suanleme.cn/huang5876/hivision_idphotos:latest",
                  "remote_ports": [],
              }
          ],
      }
  ).json().get("data", {}).get("deployment_yaml", None)

  # 6. 用校验后的yaml创建任务
  task = gjRequest.request(
      is_encrypt=True,
      uri="/api/deployment/task/encrypt/create",
      json_data={
          "task_name": "d08141011-hivisionidphotoslate",
          "resources": [
              {
                  "mark": "ha8GDGEAORN3a9Hhu7X+W/lveP9CW2eBkI+oB/QJLRcfvP7UMvAlhbDPib2YTSwc3AN4DULuanCCqEj1LwDsR/IhlpYRSzIvKasM+AcJsuNXRGWqp1qI1Tx3A4TqmQRdHvNEuWujXhXT3lnxCT/0ysk+OmC4WeIxe+zEUhoqUglpD17PYCIXbScXzAe9",
              }
          ],
          "points": 1,
          "services": [
              {
                  "service_name": "d1755137515195-34748",
                  "service_image": "harbor.suanleme.cn/huang5876/hivision_idphotos:latest",
                  "remote_ports": [],
              }
          ],
          "deployment_yaml": deployment_yaml
      }
  )

  print(task.json().get("data", {}).get("task_id", None))

  pass
