"""
共绩算力 Open API RSA 模式调用工具类

本模块提供了一个完整的 RSA 加验签和加密的 API 调用工具类，支持：
1. RSA-SHA256 签名生成
2. RSA 公钥加密请求体
3. 自动化的 HTTP 请求发送
4. 完整的错误处理

主要特性：
- 支持带密码的私钥文件
- 自动分段加密大数据
- 灵活的请求方法支持
- 完整的请求头构建

使用前准备：
1. 安装依赖：pip install cryptography requests
2. 准备 RSA 密钥对文件
3. 获取 API 密钥和平台地址

作者：共绩算力技术团队
版本：1.0.0
"""

import base64
import json
import time

import requests
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class GjRequest:
    """
    共绩算力 Open API RSA 模式请求工具类
    
    该类封装了完整的 RSA 加验签和加密流程，提供简单易用的 API 调用接口。
    
    主要功能：
    - 自动读取和管理 RSA 密钥对
    - 生成符合平台规范的签名
    - 支持请求体加密
    - 发送 HTTP 请求并返回响应
    
    使用流程：
    1. 实例化类并传入必要参数
    2. 调用 request() 方法发送请求
    3. 处理返回的响应对象
    
    示例：
        gj_request = GjRequest(
            base_url="https://openapi.suanli.cn",
            api_key="your-api-key",
            private_key_path="./private.key",
            public_key_path="./public.pem",
            private_key_pwd=None
        )
        
        response = gj_request.request(
            uri="/api/deployment/resource/search",
            method="GET"
        )
    """
    
    # API 版本号，根据平台要求设置
    version = 1

    def __init__(
        self,
        base_url: str,
        api_key: str,
        private_key_path: str,
        public_key_path: str,
        private_key_pwd: str | None,
    ):
        """
        初始化 GjRequest 实例
        
        Args:
            base_url (str): API 网关基础地址，如 "https://openapi.suanli.cn"
            api_key (str): 平台分配的 API 密钥，用于认证和签名
            private_key_path (str): RSA 私钥文件路径，用于生成签名
            public_key_path (str): RSA 公钥文件路径，用于加密请求体
            private_key_pwd (str | None): 私钥文件密码，如果私钥未加密则为 None
            
        Raises:
            Exception: 当密钥文件读取失败或格式错误时抛出异常
            
        注意：
            - 私钥文件必须妥善保管，切勿泄露
            - 公钥文件用于加密，私钥文件用于签名
            - 如果私钥有密码保护，请确保传入正确的密码
        """
        self.base_url = base_url
        # 初始化时读取密钥文件，避免重复读取
        self.public_key = self.read_public_key(public_key_path)
        self.private_key = self.read_private_key(private_key_path, private_key_pwd)
        self.api_key = api_key

    @staticmethod
    def read_private_key(private_key_path: str, private_key_pwd: bytes | None = None):
        """
        读取并解析 RSA 私钥文件
        
        支持多种私钥格式：
        - PKCS#1 格式 (-----BEGIN RSA PRIVATE KEY-----)
        - PKCS#8 格式 (-----BEGIN PRIVATE KEY-----)
        
        Args:
            private_key_path (str): 私钥文件路径
            private_key_pwd (bytes | None): 私钥密码，如果私钥未加密则为 None
            
        Returns:
            解析后的私钥对象，可直接用于签名操作
            
        Raises:
            Exception: 当文件不存在或解析失败时抛出异常
            
        注意事项：
            - 确保私钥文件路径正确
            - 如果私钥有密码，请传入正确的密码
            - 私钥文件应为 PEM 格式
        """
        try:
            # 读取私钥文件
            with open(private_key_path, "rb") as key_file:
                private_key = serialization.load_pem_private_key(
                    key_file.read(),
                    password=private_key_pwd,  # 如果私钥有密码，请在此提供
                    backend=default_backend()
                )
        except FileNotFoundError:
            raise Exception(f"错误：私钥文件未找到：{private_key_path}")
        except Exception as e:
            raise Exception(f"错误：加载私钥失败：{e}")
        return private_key

    @staticmethod
    def read_public_key(public_key_path: str):
        """
        读取并解析 RSA 公钥文件
        
        支持标准 PEM 格式的公钥文件：
        - PKCS#1 格式 (-----BEGIN RSA PUBLIC KEY-----)
        - PKCS#8 格式 (-----BEGIN PUBLIC KEY-----)
        
        Args:
            public_key_path (str): 公钥文件路径
            
        Returns:
            解析后的公钥对象，可用于加密操作
            
        Raises:
            Exception: 当文件不存在或解析失败时抛出异常
            
        注意事项：
            - 确保公钥文件路径正确
            - 公钥文件应为 PEM 格式
            - 公钥用于加密，私钥用于签名
        """
        try:
            with open(public_key_path, "rb") as key_file:
                # 尝试加载 PEM 格式的公钥
                public_key = serialization.load_pem_public_key(
                    key_file.read(),
                    backend=default_backend()
                )
        except FileNotFoundError:
            raise Exception(f"错误：公钥文件未找到：{public_key_path}")
        except Exception as e:
            raise Exception(f"错误：加载公钥失败：{e}")
        return public_key

    def gen_sign(
        self,
        uri: str,
        version: int,
        timestamp: int,
        token: int,
        body: str
    ):
        """
        生成符合平台规范的 RSA-SHA256 签名
        
        签名算法说明：
        1. 构建待签名字符串：uri\nversion\ntimestamp\ntoken\nbody
        2. 使用 RSA-SHA256 算法进行签名
        3. 对签名结果进行 Base64 编码
        
        签名字符串格式：
        - uri: API 接口路径，如 "/api/deployment/resource/search"
        - version: API 版本号
        - timestamp: 时间戳（毫秒）
        - token: API 密钥
        - body: 请求体内容，如果为空则为空字符串
        
        Args:
            uri (str): API 接口路径，必须以 "/" 开头
            version (int): API 版本号
            timestamp (int): 时间戳，毫秒级
            token (int): API 密钥
            body (str): 请求体内容，如果为空则为空字符串
            
        Returns:
            str: Base64 编码的签名字符串
            
        注意事项：
            - 确保时间戳为毫秒级
            - 请求体为空时，body 参数应为空字符串
            - 签名使用 PKCS1v15 填充和 SHA256 哈希算法
        """
        # 构建待签名字符串，严格按照平台规范
        sign_str = f"{uri}\n{version}\n{timestamp}\n{token}\n{body}"
        
        # 使用 RSA 私钥和 SHA-256 算法进行签名
        sign_encrypt = self.private_key.sign(
            sign_str.encode('utf-8'),
            padding.PKCS1v15(),  # 填充方式：PKCS1v15
            hashes.SHA256()      # 哈希算法：SHA-256
        )
        
        # 将签名结果进行 Base64 编码
        sign_str_base64 = base64.b64encode(sign_encrypt).decode('utf-8')
        return sign_str_base64

    def encrypt_body(
        self,
        data: str,
    ):
        """
        使用 RSA 公钥加密请求体数据
        
        加密流程：
        1. 将数据转换为 JSON 字符串
        2. 将 JSON 字符串转换为字节数组
        3. 分段加密（RSA 加密有长度限制）
        4. 合并加密结果并进行 Base64 编码
        
        分段加密说明：
        - RSA-2048 密钥最大加密长度为 256 字节
        - 减去 PKCS1v15 填充后，实际可加密长度为 244 字节
        - 超过此长度的数据需要分段加密
        
        Args:
            data (str): 待加密的数据，通常为 JSON 字符串
            
        Returns:
            str: Base64 编码的加密数据
            
        Raises:
            Exception: 当加密失败时抛出异常
            
        注意事项：
            - 加密会增加数据长度
            - 分段加密会生成多个加密块
            - 返回结果为 Base64 编码的字符串
        """
        try:
            # 将数据转换为紧凑的 JSON 字符串（无空格）
            json_str = json.dumps(data, separators=(',', ':'), ensure_ascii=False)
            data_bytes = json_str.encode('utf-8')

            encrypted_chunks = []

            # 分段加密：每次最多加密 244 字节
            start = 0
            data_len = len(data_bytes)
            while start < data_len:
                end = min(start + 244, data_len)
                chunk = data_bytes[start:end]
                
                # 使用 RSA 公钥加密当前数据块
                encrypted_chunk = self.public_key.encrypt(
                    chunk,
                    padding.PKCS1v15()  # 使用 PKCS1v15 填充
                )
                encrypted_chunks.append(encrypted_chunk)
                start = end

            # 合并所有加密块
            encrypted_data = b''.join(encrypted_chunks)
            
            # 将加密结果进行 Base64 编码
            encrypted_base64 = base64.b64encode(encrypted_data).decode('utf-8')

            return encrypted_base64
        except Exception as e:
            # 记录错误但不暴露敏感信息
            raise Exception(f"错误：数据加密失败：{e}")

    def request(
        self,
        uri: str,
        is_encrypt: bool = False,
        method: str | None = None,
        json_data: dict | None = None,
        params: dict | None = None
    ):
        """
        发送 HTTP 请求到指定的 API 接口
        
        完整的请求流程：
        1. 确定 HTTP 方法（GET/POST）
        2. 处理请求体（可选加密）
        3. 构建完整 URL
        4. 生成时间戳和签名
        5. 设置请求头
        6. 发送请求并返回响应
        
        方法自动判断逻辑：
        - 如果未指定方法且无请求体 → GET 请求
        - 如果未指定方法但有请求体 → POST 请求
        - 如果明确指定方法 → 使用指定方法
        
        Args:
            uri (str): API 接口路径，如 "/api/deployment/resource/search"
            is_encrypt (bool): 是否加密请求体，默认 False
            method (str | None): HTTP 方法，如 "GET", "POST"，默认自动判断
            json_data (dict | None): 请求体数据，JSON 格式，默认 None
            params (dict | None): URL 查询参数，默认 None
            
        Returns:
            requests.Response: HTTP 响应对象
            
        请求头说明：
            - Content-Type: application/json
            - version: API 版本号
            - timestamp: 时间戳（毫秒）
            - sign_str: RSA 签名
            - token: API 密钥
            
        注意事项：
            - 时间戳自动生成，确保与服务器时间同步
            - 签名自动生成，无需手动计算
            - 支持 URL 查询参数
            - 自动处理 URI 路径格式
        """
        # 自动判断 HTTP 方法
        if method is None and json_data is None:
            method = "GET"
        if method is None and json_data is not None:
            method = "POST"

        # 处理请求体
        request_body = json.dumps(json_data, separators=(',', ':')) if json_data is not None else ""
        
        # 如果需要加密，使用公钥加密请求体
        if is_encrypt and self.public_key is not None and json_data is not None:
            request_body = self.encrypt_body(json_data)

        # 确保 URI 以 "/" 开头
        if not uri.startswith("/"):
            uri = "/" + uri
        
        # 构建完整 URL
        url = self.base_url + uri

        # 添加查询参数
        if params is not None:
            url += "?" + "&".join(f"{k}={v}" for k, v in params.items())

        # 生成时间戳（毫秒级）
        timestamp = int(time.time() * 1000)
        
        # 生成签名
        sign_str = self.gen_sign(
            uri=uri,
            version=self.version,
            timestamp=timestamp,
            token=self.api_key,
            body=request_body,
        )

        # 构建请求头
        headers = {
            "Content-Type": "application/json",
            "version": str(self.version),
            "timestamp": str(timestamp),
            "sign_str": sign_str,
            "token": self.api_key
        }

        # 发送 HTTP 请求
        res = requests.request(
            method=method,
            url=url,
            data=request_body,
            headers=headers
        )

        return res


# 使用示例和测试代码
if __name__ == "__main__":
    """
    主程序入口，演示如何使用 GjRequest 类
    
    使用前请确保：
    1. 已安装必要的依赖库
    2. 密钥文件路径正确
    3. API 密钥有效
    4. 网络连接正常
    """
    
    # 创建 GjRequest 实例
    gjRequest = GjRequest(
        base_url="https://openapi.suanli.cn",                    # API 网关地址
        api_key="984de995-3360-4426-931e-8f466d79a50a-20250813173729",  # 您的 API 密钥
        private_key_path="./private.key",                        # 私钥文件路径
        public_key_path="./public.pem",                          # 公钥文件路径
        private_key_pwd=None,                                    # 私钥密码（如果有）
    )
    
    # 发送 GET 请求示例
    response = gjRequest.request(
        uri="/api/deployment/resource/search",  # API 接口路径
        # method="GET",                        # 可选：明确指定方法
        # is_encrypt=False,                    # 可选：是否加密请求体
        # params={"region": "beijing"}         # 可选：URL 查询参数
    )
    
    # 打印响应结果
    print(f"状态码: {response.status_code}")
    print(f"响应头: {dict(response.headers)}")
    print(f"响应体: {response.text}")
    
    # POST 请求示例（带加密）
    # post_response = gjRequest.request(
    #     uri="/api/deployment/task/create",
    #     method="POST",
    #     json_data={
    #         "task_name": "test-task",
    #         "resources": [{"mark": "resource_mark"}],
    #         "points": 1,
    #         "services": [{
    #             "service_name": "test-service",
    #             "service_image": "harbor.suanleme.cn/library/ffmpeg-api:cpu",
    #             "remote_ports": [{"service_port": 8000}],
    #             "env": None,
    #             "storage_config": None
    #         }]
    #     },
    #     is_encrypt=True  # 启用请求体加密
    # )
