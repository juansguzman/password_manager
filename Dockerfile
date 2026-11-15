# Use a lightweight, official Python image
FROM python:3.9-slim

# Create a non-root user for security
RUN useradd -m appuser

# Set the working directory
WORKDIR /app

# Install dependencies first (leverages Docker cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the application code
COPY . .

# Create the data directory and set permissions for the non-root user

RUN mkdir -p data && chown -R appuser:appuser /app
# Switch to the non-root user
USER appuser

# Expose the port the API runs on
EXPOSE 8000

# Start the application
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]