FROM python:2.7.18-slim
ARG APP_FILE=app.py
WORKDIR /apps
COPY app/ /apps/
RUN pip install --no-cache-dir -U "pip<21" "setuptools<45" && \
    pip install --no-cache-dir -r /apps/requirements-run.txt
ENV APP_FILE=${APP_FILE}
EXPOSE 5050
CMD ["sh","-c","cp /apps/$APP_FILE /apps/_run.py && python /apps/_run.py"]
